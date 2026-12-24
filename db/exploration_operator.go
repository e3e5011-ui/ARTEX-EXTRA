package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// 操作员直控(operator direct control)与拒绝检疫(refusal quarantine)用到的探索图写方法。
// 放在独立文件里,是为了不把 exploration.go 继续撑大;语义与那边完全一致:
// 每个方法都按 exploration_id + kind 收敛,绝不会凭 id 串改到别的任务/别的类型的节点。
//
// 两条贯穿式原则(见 docs/OPERATOR_AND_REFUSAL_PATCH_20261224.md):
//  1. 溯源 + 锁(provenance + lock):操作员新建/修改的节点 origin='operator'、locked=true,
//     agent 侧工具不得再改写或删除它——操作员的编辑就是 ground truth。
//  2. 每一次操作员改动都要唤醒 planner,让重规划立刻从【已被纠正】的状态重新开始。

// OriginOperator marks a node authored or edited by the human operator through the
// direct-control APIs. Distinct from 'human' (the main-agent chat acting for a
// human): an operator node outranks anything the agent chain can write.
const OriginOperator = "operator"

// IntentBlockedModelRefusal 的 fact 检疫状态:fact 的 kind CHECK 允许
// confirmed|dismissed|origin,所以"软删除"落在 dismissed,节点与血缘全保留。
const StateFactDismissed = "dismissed"

// ---------- 拒绝检疫 (Patch Set A) ----------

// ReplaceIntentResultSummary rewrites the latest kind='result' activity row of an
// intent's session — the one-liner the UI shows as "this run's result" and the one
// the planner digest quotes. Used when a run ended in a model refusal: the refusal
// body must never be the displayed result. Both summary and detail are replaced, so
// nothing can read the original text back out. No result row yet → no-op, no error.
func (s *ExplorationStore) ReplaceIntentResultSummary(intentID int64, text string) error {
	if intentID <= 0 {
		return nil
	}
	_, err := s.db.Exec(`
UPDATE activity SET summary=$1, detail=$1
WHERE id = (
    SELECT id FROM activity
    WHERE exploration_id=$2 AND node_id=$3 AND kind='result'
    ORDER BY id DESC LIMIT 1
)`, utf8Clean(text), s.expID, intentID)
	return err
}

// LatestResultSummary returns an intent session's newest kind='result' summary —
// the one-line conclusion the run ended on. One indexed row, so the settle path can
// afford to check it on every finished intent (the refusal check in runIntent does).
// Empty string, no error, when the run wrote no result row.
func (s *ExplorationStore) LatestResultSummary(intentID int64) (string, error) {
	if intentID <= 0 {
		return "", nil
	}
	var summary sql.NullString
	err := s.db.QueryRow(`SELECT summary FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND kind='result'
ORDER BY id DESC LIMIT 1`, s.expID, intentID).Scan(&summary)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return summary.String, nil
}

// QuarantineRefusalFacts soft-deletes (state='dismissed') the facts an intent wrote
// while it was refusing. isRefusal is applied to each candidate's payload summary —
// the caller passes the shared refusal matcher (agent.IsRefusalSummary), so storage
// stays free of the pattern list.
//
// Only a fact that satisfies ALL THREE narrowing conditions is quarantined:
// summary matches the refusal patterns, confidence=='inferred', and evidence is
// empty. A legitimate finding (evidence present, or confidence=observed) is never
// touched even when its wording looks like a refusal. The node and its lineage are
// kept — this is a quarantine, not a delete, so an operator can revive it with the
// fact-edit API. Returns how many facts were quarantined.
func (s *ExplorationStore) QuarantineRefusalFacts(intentID int64, isRefusal func(string) bool) (int, error) {
	if intentID <= 0 || isRefusal == nil {
		return 0, nil
	}
	ids, err := s.FactsYielded(intentID)
	if err != nil {
		return 0, err
	}
	quarantined := 0
	for _, id := range ids {
		n, err := s.GetNode(id)
		if err != nil || n == nil || n.Kind != KindFact || n.State != "confirmed" {
			continue
		}
		if n.Locked { // 操作员锁定的事实不动(见跨切面原则 1)
			continue
		}
		var p struct {
			Summary    string `json:"summary"`
			Evidence   string `json:"evidence"`
			Confidence string `json:"confidence"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if p.Evidence != "" || p.Confidence != "inferred" || !isRefusal(p.Summary) {
			continue
		}
		if _, err := s.db.Exec(`
UPDATE exploration_nodes
SET state=$1, content_version=content_version+1
WHERE id=$2 AND exploration_id=$3 AND kind='fact'`, StateFactDismissed, id, s.expID); err != nil {
			return quarantined, err
		}
		quarantined++
	}
	return quarantined, nil
}

// ---------- 操作员直控:意图 / 事实 (Patch Set B) ----------

// UpdateIntentPayload rewrites an intent's one-sentence direction (payload summary),
// preserving every other payload key (asset_ids / expected_gain / basis / parent_ids)
// so an operator edit never silently drops the intent's provenance. Mirrors
// UpdateGoalPayload: scoped to kind='intent' so it can never mutate a goal/fact by id.
// Only non-running states may be edited — rewriting the direction of a live worker
// would leave the running prompt and the stored intent disagreeing.
// lock=true stamps origin='operator' + locked=true (operator edits are ground truth).
func (s *ExplorationStore) UpdateIntentPayload(id int64, summary string, lock bool) error {
	n, err := s.GetNode(id)
	if err != nil {
		return err
	}
	if n == nil || n.Kind != KindIntent {
		return fmt.Errorf("意图不存在")
	}
	switch n.State {
	case "open", "paused", "blocked", "exhausted":
	default:
		return fmt.Errorf("仅 open/paused/blocked/exhausted 的意图可以修改方向(当前 %s)", n.State)
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil || p == nil {
		p = map[string]any{}
	}
	p["summary"] = summary
	raw, _ := json.Marshal(p)
	q := `UPDATE exploration_nodes SET payload=$1, content_version=content_version+1
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`
	if lock {
		q = `UPDATE exploration_nodes SET payload=$1, content_version=content_version+1,
origin='` + OriginOperator + `', locked=true
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`
	}
	res, err := s.db.Exec(q, jsonbClean(raw), id, s.expID)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return fmt.Errorf("意图不存在")
	}
	return nil
}

// UpdateFactPayload rewrites a fact's summary/detail/evidence/confidence — the
// operator fixing a wrong or poisoned conclusion. An empty string leaves that field
// as it was (so a summary-only correction keeps the evidence). state, when
// non-empty, also flips the fact between 'confirmed' and 'dismissed', which is how
// an operator revives a quarantined fact or dismisses a bad one.
// lock=true stamps origin='operator' + locked=true.
func (s *ExplorationStore) UpdateFactPayload(id int64, summary, detail, evidence, confidence, state string, lock bool) error {
	n, err := s.GetNode(id)
	if err != nil {
		return err
	}
	if n == nil || n.Kind != KindFact {
		return fmt.Errorf("事实不存在")
	}
	if n.State == StateOrigin {
		return fmt.Errorf("任务根事实不可修改")
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil || p == nil {
		p = map[string]any{}
	}
	for k, v := range map[string]string{
		"summary": summary, "detail": detail,
		"evidence": evidence, "confidence": confidence,
	} {
		if v != "" {
			p[k] = v
		}
	}
	raw, _ := json.Marshal(p)
	if state != "" && state != "confirmed" && state != StateFactDismissed {
		return fmt.Errorf("state 必须是 confirmed 或 dismissed")
	}
	newState := n.State
	if state != "" {
		newState = state
	}
	q := `UPDATE exploration_nodes SET payload=$1, state=$2, content_version=content_version+1
WHERE id=$3 AND exploration_id=$4 AND kind='fact'`
	if lock {
		q = `UPDATE exploration_nodes SET payload=$1, state=$2, content_version=content_version+1,
origin='` + OriginOperator + `', locked=true
WHERE id=$3 AND exploration_id=$4 AND kind='fact'`
	}
	res, err := s.db.Exec(q, jsonbClean(raw), newState, id, s.expID)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return fmt.Errorf("事实不存在")
	}
	return nil
}

// DeleteFact hard-deletes a fact node; scoped to kind='fact' so it can never drop an
// intent/goal by id. Edges (yields / derived_from / covers) and anchors reference it
// ON DELETE CASCADE, so they go with it; activity.node_id is ON DELETE SET NULL.
// The task root fact (state='origin') is refused — deleting it would orphan every
// intent's lineage. Mirrors DeleteGoal.
func (s *ExplorationStore) DeleteFact(id int64) error {
	n, err := s.GetNode(id)
	if err != nil {
		return err
	}
	if n == nil || n.Kind != KindFact {
		return fmt.Errorf("事实不存在")
	}
	if n.State == StateOrigin {
		return fmt.Errorf("任务根事实不可删除")
	}
	res, err := s.db.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='fact'`, id, s.expID)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return fmt.Errorf("事实不存在")
	}
	return nil
}

// ---------- 跨切面:溯源 + 锁 ----------

// SetNodeLocked marks (or unmarks) a node as operator-authored ground truth. A
// locked node may not be modified or deleted by any agent-side tool; only the
// operator APIs can. Scoped to this exploration.
func (s *ExplorationStore) SetNodeLocked(id int64, locked bool) error {
	res, err := s.db.Exec(`UPDATE exploration_nodes SET locked=$1 WHERE id=$2 AND exploration_id=$3`, locked, id, s.expID)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return fmt.Errorf("节点不存在")
	}
	return nil
}

// NodeLocked reports whether a node is operator-locked. A missing node is reported
// as unlocked (the caller's own existence check owns that error), so a lock probe
// never turns a "not found" into a confusing "locked".
func (s *ExplorationStore) NodeLocked(id int64) bool {
	var locked bool
	if err := s.db.QueryRow(`SELECT COALESCE(locked,false) FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2`, id, s.expID).Scan(&locked); err != nil {
		return false
	}
	return locked
}

// AddOperatorIntent injects an intent the human operator wrote directly, bypassing
// the planner: origin='operator', locked=true, state='open' so a worker claims it on
// the next frontier pass. priority defaults to the planner's own high-priority band
// when the caller passes 0 — an operator's direction should not queue behind
// machine-generated ones.
func (s *ExplorationStore) AddOperatorIntent(payload map[string]any, priority int, anchors []int64) (int64, error) {
	if priority <= 0 {
		priority = 9
	}
	id, err := s.AddNode(KindIntent, payload, priority, "open", OriginOperator, anchors)
	if err != nil {
		return 0, err
	}
	if err := s.SetNodeLocked(id, true); err != nil {
		return id, err // 节点已建好,锁没打上:返回 id 让调用方可继续,错误如实上报
	}
	return id, nil
}

// ---------- 操作员指令 (operator directives, Patch Set B4) ----------

// Directive is one always-on operator steering note for a task. Unlike a Constraint
// (allow/deny boundary, injected but deliberately NOT planner-waking), a directive is
// a positive instruction — "把重点放在认证绕过"、"模型拒绝时换 X 模型重派" — and posting
// one wakes the planner so re-planning starts from it immediately.
type Directive struct {
	ID        int64     `json:"id"`
	Text      string    `json:"text"`
	Active    bool      `json:"active"`
	Origin    string    `json:"origin,omitempty"` // operator | human | system
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListDirectives returns this exploration's directives, active first, newest first
// within each group (stable render order for the prompt block + UI).
func (s *ExplorationStore) ListDirectives() ([]Directive, error) {
	rows, err := s.db.Query(`
SELECT id, text, active, COALESCE(origin,''), created_at, updated_at
FROM task_directives WHERE exploration_id=$1
ORDER BY (NOT active), id DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Directive
	for rows.Next() {
		var d Directive
		if err := rows.Scan(&d.ID, &d.Text, &d.Active, &d.Origin, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ActiveDirectives returns only the active directive texts, newest first — what the
// planner/worker prompt block renders each run.
func (s *ExplorationStore) ActiveDirectives() ([]string, error) {
	rows, err := s.db.Query(`SELECT text FROM task_directives
WHERE exploration_id=$1 AND active ORDER BY id DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AddDirective inserts one directive (active by default) and returns its id.
func (s *ExplorationStore) AddDirective(text, origin string) (int64, error) {
	if origin == "" {
		origin = OriginOperator
	}
	var id int64
	err := s.db.QueryRow(`
INSERT INTO task_directives(exploration_id, text, origin)
VALUES ($1, $2, $3) RETURNING id`, s.expID, utf8Clean(text), origin).Scan(&id)
	return id, err
}

// UpdateDirective rewrites a directive's text and/or active flag; scoped to this
// exploration. Returns an error if no such directive exists.
func (s *ExplorationStore) UpdateDirective(id int64, text string, active bool) error {
	res, err := s.db.Exec(`
UPDATE task_directives SET text=$1, active=$2, updated_at=now()
WHERE id=$3 AND exploration_id=$4`, utf8Clean(text), active, id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("指令不存在")
	}
	return nil
}

// DeleteDirective removes a directive; scoped to this exploration.
func (s *ExplorationStore) DeleteDirective(id int64) error {
	res, err := s.db.Exec(`DELETE FROM task_directives WHERE id=$1 AND exploration_id=$2`, id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("指令不存在")
	}
	return nil
}
