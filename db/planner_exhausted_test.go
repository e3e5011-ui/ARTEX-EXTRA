package db

import (
	"os"
	"testing"
)

// 探尽申报 + 边际收益统计的 DB 层测试。需要隔离的测试库:
// ARTEX_PG_DSN=postgres://.../artex_test go test ./db/ -run TestPlannerExhausted
func TestPlannerExhaustedAndYieldStats(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("exhausted test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	ts := d.Exploration(expID)

	// 造 3 个已结束意图:最近两个无 finding,最早一个有 finding。
	mkIntent := func(summary, state string, yieldFinding bool) int64 {
		id, err := ts.AddIntent(map[string]any{"summary": summary}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := ts.SetNodeState(id, state); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE exploration_nodes SET completed_at=now() WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if yieldFinding {
			fid, err := ts.AddNode(KindFinding, map[string]any{"summary": "vuln"}, 5, "confirmed", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := ts.Link(id, RelYields, fid); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	mkIntent("old with finding", "done", true)
	mkIntent("recent exhausted", "exhausted", false)
	mkIntent("recent done no finding", "done", false)

	ys, err := ts.IntentYieldStats(20)
	if err != nil {
		t.Fatal(err)
	}
	if ys["finished"] != 3 || ys["with_finding"] != 1 || ys["consecutive_no_finding"] != 2 {
		t.Fatalf("yield stats = %v", ys)
	}

	// 申报 → 生效;新 hint(人的输入)→ 自动解除。
	if _, active, err := ts.PlannerExhausted(); err != nil || active {
		t.Fatalf("before declare: active=%v err=%v", active, err)
	}
	declID, err := ts.DeclarePlannerExhausted("covered x", "remaining y", "needs z")
	if err != nil || declID == 0 {
		t.Fatalf("declare: id=%d err=%v", declID, err)
	}
	decl, active, err := ts.PlannerExhausted()
	if err != nil || !active || decl.ID != declID {
		t.Fatalf("after declare: active=%v decl=%v err=%v", active, decl, err)
	}
	// watcher 裁决节点是审计上报、不是人的新输入,不能解除申报。
	if _, err := ts.AddNode(KindHint, map[string]any{"type": WatcherVerdictType, "verdict": "endorse_exhausted", "finished_at_audit": 3, "declaration_id": declID}, 0, "active", "watcher", nil); err != nil {
		t.Fatal(err)
	}
	if _, active, err := ts.PlannerExhausted(); err != nil || !active {
		t.Fatalf("watcher verdict must not supersede declaration: active=%v err=%v", active, err)
	}
	if last, err := ts.LastWatcherVerdict(); err != nil || last == nil {
		t.Fatalf("LastWatcherVerdict: %v %v", last, err)
	}
	if _, err := ts.AddNode(KindHint, map[string]any{"text": "human hint"}, 0, "active", "human", nil); err != nil {
		t.Fatal(err)
	}
	if _, active, err := ts.PlannerExhausted(); err != nil || active {
		t.Fatalf("after human hint should be superseded: active=%v err=%v", active, err)
	}
}
