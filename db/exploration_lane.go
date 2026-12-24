package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// 混合执行车道(hybrid lane)：一条意图是交给 LLM worker 探(lane="ai")，还是交给
// 确定性的 RuleWorker 按可执行剧本跑(lane="deterministic")。
//
// 存储选择(见 docs/HYBRID_DETERMINISTIC_LANE_20261224.md §2)：车道与 token 预算
// 都落在意图 payload 的 JSON 里，不新增列——exploration_nodes 的 payload 是 jsonb，
// 已经承载 summary/asset_ids/expected_gain 等规划者字段，多两个键既不动 schema.sql、
// 不需要迁移，也不会让任何既有读路径改变行为(缺省字段 = lane "ai")。读写都在 Go 侧
// 整体改写 payload，所以同一套代码在 PostgreSQL 与测试用的 sqlite 上都成立。
const (
	// LaneAI 是默认车道：LLM worker 执行，行为与本补丁之前完全一致。
	LaneAI = "ai"
	// LaneDeterministic 是零 token 车道：RuleWorker 跑可执行剧本，不实例化任何 LLM 客户端。
	LaneDeterministic = "deterministic"
)

// IntentLane 是一条意图的执行车道与预算。TokenBudget 为 0 表示不限额。
type IntentLane struct {
	Lane        string `json:"lane"`
	TokenBudget int    `json:"token_budget,omitempty"`
	// Playbook 是确定性车道要跑的可执行剧本类别(playbooks.ExecPlaybook.Class)。
	// 空字符串表示由 RuleWorker 按意图内容自行解析(见 agent.ResolvePlaybookClass)。
	Playbook string `json:"playbook,omitempty"`
}

// NormalizeLane 把任意外部输入收敛到两个合法车道之一。未知/空值一律回落 LaneAI，
// 所以一条被手工编辑坏的 payload 最多退回默认行为，绝不会凭空进确定性车道。
func NormalizeLane(lane string) string {
	switch strings.ToLower(strings.TrimSpace(lane)) {
	case LaneDeterministic, "det", "rule":
		return LaneDeterministic
	default:
		return LaneAI
	}
}

// LaneFromPayload 从意图 payload 里读出车道设置。payload 为空或不可解析时返回默认
// 车道(ai)，与"字段不存在"同义——这保证既有意图的行为逐字不变。
func LaneFromPayload(payload json.RawMessage) IntentLane {
	out := IntentLane{Lane: LaneAI}
	if len(payload) == 0 {
		return out
	}
	var p struct {
		Lane        string `json:"lane"`
		TokenBudget int    `json:"token_budget"`
		Playbook    string `json:"playbook"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return out
	}
	out.Lane = NormalizeLane(p.Lane)
	if p.TokenBudget > 0 {
		out.TokenBudget = p.TokenBudget
	}
	out.Playbook = strings.TrimSpace(p.Playbook)
	return out
}

// IntentLane 读一条意图的车道设置。节点不存在时返回错误；不是 intent 的节点同样报错，
// 避免凭 id 串到别的类型上。
func (s *ExplorationStore) IntentLane(id int64) (IntentLane, error) {
	var raw []byte
	err := s.db.QueryRow(`SELECT payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, id, s.expID).Scan(&raw)
	if err == sql.ErrNoRows {
		return IntentLane{Lane: LaneAI}, fmt.Errorf("意图不存在: #%d", id)
	}
	if err != nil {
		return IntentLane{Lane: LaneAI}, fmt.Errorf("读取意图 #%d 车道失败: %w", id, err)
	}
	return LaneFromPayload(raw), nil
}

// SetIntentLane 整体改写一条意图 payload 里的车道字段(lane / token_budget / playbook)。
// 其余字段逐字保留：读出 → 改键 → 写回，不依赖任何数据库侧 JSON 函数，所以
// PostgreSQL 与测试夹具用的 sqlite 行为一致。budget<=0 表示清掉预算(不限额)。
func (s *ExplorationStore) SetIntentLane(id int64, lane string, budget int, playbook string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("切换意图 #%d 车道失败: %w", id, err)
	}
	defer tx.Rollback()
	var raw []byte
	if err := tx.QueryRow(`SELECT payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, id, s.expID).Scan(&raw); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("意图不存在: #%d", id)
		}
		return fmt.Errorf("读取意图 #%d payload 失败: %w", id, err)
	}
	payload := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			// payload 不是对象(历史脏数据)时不要静默吞掉原文：另起一个对象并留档。
			payload = map[string]any{"summary": string(raw)}
		}
	}
	payload["lane"] = NormalizeLane(lane)
	if budget > 0 {
		payload["token_budget"] = budget
	} else {
		delete(payload, "token_budget")
	}
	if p := strings.TrimSpace(playbook); p != "" {
		payload["playbook"] = p
	}
	next, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("序列化意图 #%d payload 失败: %w", id, err)
	}
	if _, err := tx.Exec(`UPDATE exploration_nodes
SET payload=$1, content_version=content_version+1
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, string(jsonbClean(next)), id, s.expID); err != nil {
		return fmt.Errorf("写入意图 #%d 车道失败: %w", id, err)
	}
	return tx.Commit()
}

// EscalateIntentToAI 把一条确定性意图升级为 AI 车道(保留 playbook 字段作为溯源：
// 升级后 LLM worker 能看到这条意图原本跑过哪个剧本)。已经在 AI 车道上时是 no-op。
func (s *ExplorationStore) EscalateIntentToAI(id int64) error {
	cur, err := s.IntentLane(id)
	if err != nil {
		return err
	}
	if cur.Lane == LaneAI {
		return nil
	}
	return s.SetIntentLane(id, LaneAI, cur.TokenBudget, cur.Playbook)
}

// AddLaneIntent 写一条指定车道的 open 意图。origin 留空时沿用 AddIntent 的 "planner"
// 缺省值——模板规划者(0 token 播种)正是以 planner 身份写入的。
func (s *ExplorationStore) AddLaneIntent(payload map[string]any, priority int, anchors []int64, origin, lane string, budget int, playbook string) (int64, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	payload["lane"] = NormalizeLane(lane)
	if budget > 0 {
		payload["token_budget"] = budget
	}
	if p := strings.TrimSpace(playbook); p != "" {
		payload["playbook"] = p
	}
	id, err := s.AddIntent(payload, priority, anchors, origin)
	if err != nil {
		return 0, fmt.Errorf("写入确定性意图失败: %w", err)
	}
	return id, nil
}
