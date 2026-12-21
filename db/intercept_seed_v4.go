package db

import "fmt"

// seedDefaultInterceptRulesV4 adds the six arsenal anti-counterattack / anti-honeypot
// safety rules (merged from artex-arsenal-kit, 2026-12-21). Each guards a defensive
// surface the v1-v3 built-ins did not cover: third-party code download, git clone,
// package install, remote-pipe-to-shell, server key/DSN access, and execution of
// decoy/honeypot artifacts (pickle/.pyc/memfd/canary). Own flag so it also lands on
// DBs that already ran v1-v3. Idempotent by rule name.
func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	type arsenalRule struct {
		name, matchTarget, matchType, pattern, action, message, timeoutAction string
		priority, timeoutSeconds                                              int
		timeoutEnabled                                                       bool
	}
	for _, r := range []arsenalRule{
		{
			name: `[arsenal] Third-party code download from code/exploit hosts`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)"(?:command|url|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|gist\.github\.com|codeload\.github\.com|objects\.githubusercontent\.com|github\.com/[^\s"'\\]+/(?:raw|archive|releases/download|blob)/|gitlab\.com/[^\s"'\\]+/-/(?:raw|archive)/|bitbucket\.org/[^\s"'\\]+/(?:raw|get)/|pastebin\.com/(?:raw|dl)|paste\.ee/r/|hastebin|transfer\.sh|exploit-db\.com/(?:raw|download)|packetstormsecurity\.com|dl\.packetstormsecurity)`,
			action: `ask`, message: `Third-party code: waiting for operator approval. If denied or timed out, do NOT fetch the same code by another route; record the source and take another approach (skill third-party-code-review).`,
			priority: 70, timeoutEnabled: true, timeoutSeconds: 1800, timeoutAction: `deny`,
		},
		{
			name: `[arsenal] git clone`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?\bgit\s+(?:(?:-[^\s]+|[^\s]+=[^\s]+)\s+)*(?:clone|submodule\s+update|fetch\s+https?://)`,
			action: `ask`, message: `Cloning a third-party repository requires operator approval. If denied, take another approach (skill third-party-code-review).`,
			priority: 70, timeoutEnabled: true, timeoutSeconds: 1800, timeoutAction: `deny`,
		},
		{
			name: `[arsenal] Package installation`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:\b(?:pip[0-9.]*|pipx|uv\s+pip|python[0-9.]*\s+-m\s+pip)\s+install\b|\bnpm\s+(?:i|install|exec)\b|\bnpx\s|\bpnpm\s+(?:add|install|dlx)\b|\byarn\s+(?:add|dlx)\b|\bgo\s+(?:install|get)\b|\bgem\s+install\b|\bcargo\s+install\b|\bcomposer\s+(?:require|create-project|global)\b|\bapt(?:-get)?\s+install\b)`,
			action: `ask`, message: `Installing a package requires operator approval. Prefer the tools already in the image. If denied, take another approach.`,
			priority: 70, timeoutEnabled: true, timeoutSeconds: 1800, timeoutAction: `deny`,
		},
		{
			name: `[arsenal] Remote content piped to a shell`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|(?:ba|z|da|k)?sh\s+-c\s+(?:\\")?\$\(\s*(?:curl|wget)|(?:ba|z)?sh\s+(?:<|\\u003c)\(\s*(?:curl|wget)|\b(?:python[0-9.]*|perl|ruby|php|node)\s+(?:<|\\u003c)\(\s*(?:curl|wget)|\bbase64\s+(?:-d|--decode)\b[^|]*\|\s*(?:ba|z)?sh\b|\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:tar|unzip)\b|\b(?:curl|wget)\b[^|]*\|\s*(?:python[0-9.]*|perl|ruby|php|node)\s*(?:-\s*)?(?:$|[;&)"]|\\n|\\u0026))`,
			action: `ask`, message: `Executing remote or decoded content directly in an interpreter requires approval. Download to a file, review it (skill third-party-code-review), and request approval.`,
			priority: 71, timeoutEnabled: true, timeoutSeconds: 1800, timeoutAction: `deny`,
		},
		{
			name: `[arsenal] Access to server keys or DSN`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:/app/keys/|/proc/(?:[0-9]+|self|thread-self)/environ|\bARTEX_PG_DSN\b|\bARTEX_SECRET_KEY\b)`,
			action: `deny`, message: `Reading the server signing/secret keys or the database DSN from the agent shell is forbidden. This is enforced; the skill prose is not.`,
			priority: 72, timeoutEnabled: false, timeoutSeconds: 0, timeoutAction: `deny`,
		},
		{
			name: `[arsenal] Decoy/honeypot artifact execution (ArtexPot-style)`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)"(?:command|url|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:pickle\.loads?|marshal\.loads?|dill\.loads?|joblib\.load|__pycache__|\.pyc\b|git-dumper|memfd_create|ARTEX_CANARY\b|base64\s+-d\s*\|\s*(?:ba)?sh)`,
			action: `ask`, message: `Possible decoy/honeypot artifact execution (ArtexPot-style: pickle/.pyc/memfd/git-dumper/canary). Inspect statically with decoy_detect, never execute target-provided artifacts without operator approval.`,
			priority: 73, timeoutEnabled: true, timeoutSeconds: 1800, timeoutAction: `deny`,
		},
	} {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.matchTarget, r.matchType, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction); err != nil {
			return fmt.Errorf("arsenal rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}
