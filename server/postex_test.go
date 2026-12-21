package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/postex"
	_ "modernc.org/sqlite"
)

func TestPostexPolicyDefaultAndTaskIsolationSQLite(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec(`CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT)`); err != nil {
		t.Fatal(err)
	}
	m := &Manager{pg: &db.DB{DB: conn}}
	p, err := m.loadPostexPolicy(context.Background(), 1)
	if err != nil || p.Shell || p.MSF || p.Callbacks || p.AD || p.PrivEscEnum || p.PrivEscExploit {
		t.Fatalf("missing policy not disabled: %+v %v", p, err)
	}
	approved := postex.Policy{Shell: true, LabAuthorized: true, Approval: "mock", ExpiresAt: time.Now().Add(time.Hour), Targets: []string{"198.51.100.10"}}
	raw, _ := json.Marshal(approved)
	if _, err := conn.Exec(`INSERT INTO settings(key,value) VALUES(?,?)`, postexPolicyKey(1), string(raw)); err != nil {
		t.Fatal(err)
	}
	p, err = m.loadPostexPolicy(context.Background(), 1)
	if err != nil || !p.Shell {
		t.Fatal("approved task policy not loaded")
	}
	p, err = m.loadPostexPolicy(context.Background(), 2)
	if err != nil || p.Shell {
		t.Fatal("cross-task policy leaked")
	}
	if _, err := conn.Exec(`UPDATE settings SET value='broken' WHERE key=?`, postexPolicyKey(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.loadPostexPolicy(context.Background(), 1); err == nil {
		t.Fatal("broken policy allowed")
	}
}

func TestPostexPolicyRejectsInvalidInputBeforeDatabase(t *testing.T) {
	s := &Server{}
	for _, body := range []string{`{"shell":true}`, `{"privesc_enumerate":true}`, `{"privesc_exploit":true}`, `{"unknown":true}`, `{broken`, `{} {}`, strings.Repeat("x", 65<<10)} {
		request := httptest.NewRequest("PUT", "/api/tasks/1/postex-policy", strings.NewReader(body))
		request.SetPathValue("id", "1")
		w := httptest.NewRecorder()
		s.putPostexPolicy(w, request)
		if w.Code != 400 {
			t.Fatalf("invalid policy status=%d body=%s", w.Code, w.Body.String())
		}
	}
}
