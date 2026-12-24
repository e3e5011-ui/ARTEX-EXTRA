package db

// 车道读写的单元测试：用内存 sqlite 复刻 exploration_nodes 的最小列集，
// 不需要 PostgreSQL，也不需要任何模型。

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func laneFixture(t *testing.T) *DB {
	t.Helper()
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "lane.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`
CREATE TABLE exploration_nodes (
 id INTEGER PRIMARY KEY AUTOINCREMENT, exploration_id INTEGER, kind TEXT,
 payload TEXT, priority INTEGER, state TEXT, origin TEXT, owner TEXT,
 blocked_reason TEXT, delete_reason TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 locked BOOLEAN NOT NULL DEFAULT 0, content_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE exploration_anchors (node_id INTEGER, asset_id INTEGER, UNIQUE(node_id, asset_id));
CREATE TABLE exploration_edges (
 exploration_id INTEGER, src_id INTEGER, rel TEXT, dst_id INTEGER,
 UNIQUE(exploration_id, src_id, rel, dst_id));
`); err != nil {
		t.Fatal(err)
	}
	return &DB{DB: conn}
}

func TestIntentLaneDefaultsToAI(t *testing.T) {
	store := laneFixture(t).Exploration(1)
	id, err := store.AddIntent(map[string]any{"summary": "既有意图"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	lane, err := store.IntentLane(id)
	if err != nil {
		t.Fatal(err)
	}
	if lane.Lane != LaneAI || lane.TokenBudget != 0 || lane.Playbook != "" {
		t.Fatalf("既有意图的车道必须保持默认 ai: %+v", lane)
	}
	// payload 里不该凭空多出 lane 字段 —— 既有写入路径逐字未变。
	node, err := store.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if _, ok := p["lane"]; ok {
		t.Fatalf("AddIntent 不应写入 lane 字段: %s", node.Payload)
	}
	if _, err := store.IntentLane(id + 99); err == nil {
		t.Error("不存在的意图必须报错")
	}
}

func TestSetIntentLaneKeepsOtherPayloadFields(t *testing.T) {
	store := laneFixture(t).Exploration(1)
	id, err := store.AddIntent(map[string]any{"summary": "待切换", "asset_ids": []int64{7, 8}}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentLane(id, LaneDeterministic, 1500, "path-config-disclosure"); err != nil {
		t.Fatal(err)
	}
	lane, err := store.IntentLane(id)
	if err != nil {
		t.Fatal(err)
	}
	if lane.Lane != LaneDeterministic || lane.TokenBudget != 1500 || lane.Playbook != "path-config-disclosure" {
		t.Fatalf("车道未写入: %+v", lane)
	}
	node, _ := store.GetNode(id)
	var p struct {
		Summary  string  `json:"summary"`
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Summary != "待切换" || len(p.AssetIDs) != 2 {
		t.Fatalf("原有 payload 字段丢失: %s", node.Payload)
	}
	// 升级回 AI 车道：lane 翻转，playbook 作为溯源保留，预算清零不丢其它字段。
	if err := store.EscalateIntentToAI(id); err != nil {
		t.Fatal(err)
	}
	lane, _ = store.IntentLane(id)
	if lane.Lane != LaneAI || lane.Playbook != "path-config-disclosure" {
		t.Fatalf("升级后的车道不对: %+v", lane)
	}
	if err := store.EscalateIntentToAI(id); err != nil {
		t.Fatalf("重复升级必须幂等: %v", err)
	}
}

func TestAddLaneIntentAndNormalization(t *testing.T) {
	store := laneFixture(t).Exploration(1)
	id, err := store.AddLaneIntent(map[string]any{"summary": "确定性侦察"}, 8, []int64{3},
		"planner", "DETERMINISTIC", 0, "frontend-asset-audit")
	if err != nil {
		t.Fatal(err)
	}
	lane, err := store.IntentLane(id)
	if err != nil {
		t.Fatal(err)
	}
	if lane.Lane != LaneDeterministic || lane.Playbook != "frontend-asset-audit" {
		t.Fatalf("播种意图车道不对: %+v", lane)
	}
	node, _ := store.GetNode(id)
	if node.State != "open" || node.Origin != "planner" {
		t.Fatalf("播种意图应为 planner 来源的 open 意图: %+v", node)
	}
	for _, in := range []string{"", "ai", "nonsense", "AI "} {
		if got := NormalizeLane(in); got != LaneAI {
			t.Errorf("NormalizeLane(%q) = %q, 期望回落 ai", in, got)
		}
	}
	if got := NormalizeLane(" Deterministic "); got != LaneDeterministic {
		t.Errorf("NormalizeLane 未归一确定性车道: %q", got)
	}
	// 损坏的 payload 读成默认车道而不是报错。
	if lane := LaneFromPayload([]byte("not json")); lane.Lane != LaneAI {
		t.Errorf("坏 payload 应回落 ai: %+v", lane)
	}
}
