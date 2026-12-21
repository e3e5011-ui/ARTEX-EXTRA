package db

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func turnDefaultsFixture(t *testing.T) *DB {
	t.Helper()
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "defaults.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE agents (key TEXT PRIMARY KEY, max_turns INTEGER NOT NULL DEFAULT 0);
INSERT INTO agents(key) VALUES ('worker'),('planner'),('mainagent'),('custom');`); err != nil {
		t.Fatal(err)
	}
	return &DB{DB: conn}
}

func TestAgentTurnDefaultsUpgradeOnceAndPreserveOverrides(t *testing.T) {
	for _, configuredPlanner := range []int{0, 17} {
		d := turnDefaultsFixture(t)
		if _, err := d.Exec(`UPDATE agents SET max_turns=$1 WHERE key='planner'`, configuredPlanner); err != nil {
			t.Fatal(err)
		}
		if err := d.seedAgentMaxTurnsDefaults(); err != nil {
			t.Fatal(err)
		}
		wantPlanner := configuredPlanner
		if wantPlanner == 0 {
			wantPlanner = 30
		}
		for key, want := range map[string]int{"worker": 60, "planner": wantPlanner, "mainagent": 0, "custom": 0} {
			var got int
			if err := d.QueryRow(`SELECT max_turns FROM agents WHERE key=$1`, key).Scan(&got); err != nil || got != want {
				t.Fatalf("%s max_turns=%d want=%d err=%v", key, got, want, err)
			}
		}
		if _, err := d.Exec(`UPDATE agents SET max_turns=0 WHERE key='worker'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedAgentMaxTurnsDefaults(); err != nil {
			t.Fatal(err)
		}
		var got int
		if err := d.QueryRow(`SELECT max_turns FROM agents WHERE key='worker'`).Scan(&got); err != nil || got != 0 {
			t.Fatalf("restart overwrote explicit unlimited budget: got=%d err=%v", got, err)
		}
	}
}

func TestAgentTurnDefaultsRollbackIncludesMarker(t *testing.T) {
	d := turnDefaultsFixture(t)
	if _, err := d.Exec(`CREATE TRIGGER reject_planner BEFORE UPDATE ON agents
WHEN NEW.key='planner' BEGIN SELECT RAISE(FAIL, 'fixture failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedAgentMaxTurnsDefaults(); err == nil {
		t.Fatal("expected the injected update failure")
	}
	var turns, markers int
	if err := d.QueryRow(`SELECT max_turns FROM agents WHERE key='worker'`).Scan(&turns); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM settings`).Scan(&markers); err != nil {
		t.Fatal(err)
	}
	if turns != 0 || markers != 0 {
		t.Fatalf("partial migration committed: worker=%d markers=%d", turns, markers)
	}
}

func TestNewTaskHeartbeatDefaultPreservesExplicitIntervals(t *testing.T) {
	for _, tc := range []struct{ input, want int }{{0, 600}, {-1, 600}, {1, 600}, {600, 600}, {1800, 1800}, {3600, 3600}} {
		if got := normalizeHeartbeat(tc.input); got != tc.want {
			t.Fatalf("normalizeHeartbeat(%d)=%d want=%d", tc.input, got, tc.want)
		}
	}
}
