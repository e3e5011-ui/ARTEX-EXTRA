package server

// seedTemplateIntents 的接线测试：用内存 sqlite 复刻 exploration_nodes，确认一个选入
// (Remark 带标记)的任务在 Run 调用 seedTemplateIntents 时，确定性侦察意图真的被写进图；
// 而未选入的任务一条都不播。不需要 Postgres、模型或网络。

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	_ "modernc.org/sqlite"
)

func seedFixture(t *testing.T) *db.ExplorationStore {
	t.Helper()
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "seed.sqlite"))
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
	return (&db.DB{DB: conn}).Exploration(10)
}

func detIntentCount(t *testing.T, ts *db.ExplorationStore) int {
	t.Helper()
	nodes, err := ts.ListByKind(db.KindIntent, 200)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, node := range nodes {
		if db.LaneFromPayload(node.Payload).Lane == db.LaneDeterministic {
			n++
		}
	}
	return n
}

func newSeedEngine(stub func(int64) ([]string, []HybridWebAsset)) *Engine {
	e := &Engine{seedTarget: stub}
	e.SetHybridSeed(e.DefaultHybridSeed) // 与 NewEngine 的接线一致
	return e
}

func TestSeedTemplateIntentsFiresForOptedInTask(t *testing.T) {
	ts := seedFixture(t)
	e := newSeedEngine(func(int64) ([]string, []HybridWebAsset) {
		return []string{"typemoon.cloud"}, []HybridWebAsset{{ID: 2586, URL: "https://extra.typemoon.cloud"}}
	})
	task := &Task{ID: "10", Remark: "渗透 " + HybridSeedMarker, Store: ts}

	e.seedTemplateIntents(task)

	got := detIntentCount(t, ts)
	if got != len(agent.SeedPlaybookClasses) {
		t.Fatalf("选入任务应播种 %d 条确定性意图，实得 %d", len(agent.SeedPlaybookClasses), got)
	}
	// 幂等：再播一次不应撑成两份。
	e.seedTemplateIntents(task)
	if again := detIntentCount(t, ts); again != got {
		t.Fatalf("重复播种破坏幂等: %d -> %d", got, again)
	}
}

func TestSeedTemplateIntentsNoOpForUnoptedTask(t *testing.T) {
	ts := seedFixture(t)
	e := newSeedEngine(func(int64) ([]string, []HybridWebAsset) {
		return []string{"typemoon.cloud"}, []HybridWebAsset{{ID: 2586, URL: "https://extra.typemoon.cloud"}}
	})
	task := &Task{ID: "10", Remark: "普通任务", Store: ts} // 无标记 → 未选入

	e.seedTemplateIntents(task)

	if got := detIntentCount(t, ts); got != 0 {
		t.Fatalf("未选入任务不应播种任何意图，实得 %d", got)
	}
}
