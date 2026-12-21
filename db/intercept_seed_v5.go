package db

import "fmt"

// seedDefaultInterceptRulesV5 adds egress guards for ARTEX's own self-fingerprint:
// the published IOCs (threatlandscape.io, 2026-12-21) that let defenders spot ARTEX
// for free — the hardcoded scanner User-Agents, and the "letter i + digits" task/
// intent ID that leaked verbatim into target-side folders, filenames, account and
// sign-up names, and quoted commands.
//
// Two layers defend this:
//   - At the source: worker run dirs no longer use the "i<intentID>" token (see
//     agent.intentDirName — an FNV hex "run-xxxxxxxx" that can't match i\d{3,}).
//   - Here, at egress: these rules catch the IOC if it still appears in an outbound
//     tool_input (a UA an operator set by hand, a name/path the agent derived from an
//     id), so it never reaches the target. Matching tool_input only — the detection
//     signals are what WE send, which is exactly what the interceptor sees.
//
// `ask` (not silent deny) for the UA/token rules so a legitimate false positive
// (a target's own path that happens to look like i\d{4}) can be waved through by the
// operator; `deny` for the hardcoded scanner UAs, which are never legitimate on a
// target request. Idempotent by rule name; own flag so it lands on v1-v4 DBs too.
func (d *DB) seedDefaultInterceptRulesV5() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v5"); v == "done" {
		return nil
	}
	type arsenalRule struct {
		name, matchTarget, matchType, pattern, action, message, timeoutAction string
		priority, timeoutSeconds                                              int
		timeoutEnabled                                                        bool
	}
	for _, r := range []arsenalRule{
		{
			// The hardcoded scanner UAs are a free SOC detection. Never send them.
			name: `[arsenal] Self-fingerprint: ARTEX scanner User-Agent`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)(?:artex-recon|spa-api-recon(?:\s+spider)?|\bartex/[0-9]|ARTEX-worker/[0-9])`,
			action:  `deny`, message: `This request carries a hardcoded ARTEX scanner User-Agent (a published IOC). Blocked. Use the rotating browser UA from internal/httpidentity; never set a static artex/* or *-recon UA on a target request.`,
			priority: 80, timeoutEnabled: false, timeoutSeconds: 0, timeoutAction: `deny`,
		},
		{
			// The task/intent-ID "i<digits>" token leaking into a value the target sees:
			// a created folder/account/email name, or a quoted path in a command. Mirrors
			// the public IOC (^|[/\s"])i\d{3,}[\_/\\@], scoped to the string values ARTEX
			// writes (command/url/text/paste/path/name/email/username/directory/folder).
			name: `[arsenal] Self-fingerprint: task-ID i<digits> token in outbound value`, matchTarget: `tool_input`, matchType: `regex`,
			pattern: `(?i)"(?:command|url|text|paste|path|dir|directory|folder|name|account|username|email|subject|filename)"\s*:\s*"(?:i[0-9]{3,}[\\_/@.\-]|(?:[^"\\]|\\.)*?[/\\\s'"]i[0-9]{3,}[\\_/@.\-])`,
			action:  `ask`, message: `This outbound value contains an "i<digits>" token that looks like an ARTEX task/intent ID (a published fingerprint). If the id is yours, rename it (no raw i<id>; derive an opaque token) before sending. Approve only if this is the target's own string, not ours.`,
			priority: 79, timeoutEnabled: true, timeoutSeconds: 1800, timeoutAction: `deny`,
		},
	} {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.matchTarget, r.matchType, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction); err != nil {
			return fmt.Errorf("arsenal v5 rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v5", "done")
}
