package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"iter"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

// Only the SQL subset needed for worker lineage and record_fact is reproduced.
// These fixtures never resolve a PostgreSQL DSN or contact a model/target.
func workerBudgetFixture(t *testing.T) *db.DB {
	t.Helper()
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "worker.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Exec(`
CREATE TABLE exploration_nodes (
 id INTEGER PRIMARY KEY AUTOINCREMENT, exploration_id INTEGER, kind TEXT,
 payload TEXT, priority INTEGER, state TEXT, origin TEXT, owner TEXT,
 blocked_reason TEXT, delete_reason TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 locked BOOLEAN NOT NULL DEFAULT 0
);
CREATE TABLE exploration_edges (
 exploration_id INTEGER, src_id INTEGER, rel TEXT, dst_id INTEGER,
 UNIQUE(exploration_id, src_id, rel, dst_id)
);
CREATE TABLE tasks (id INTEGER PRIMARY KEY, exploration_id INTEGER,
 description TEXT, goal TEXT, status TEXT, deleted_at TIMESTAMP);
CREATE TABLE task_relations (task_id INTEGER, source_task_id INTEGER, created_at TIMESTAMP);
INSERT INTO tasks VALUES (1,10,'local','fixture','running',NULL),
 (2,20,'source','fixture','running',NULL), (3,30,'unrelated','fixture','running',NULL);
INSERT INTO task_relations VALUES (1,2,CURRENT_TIMESTAMP);
`)
	if err != nil {
		t.Fatal(err)
	}
	return &db.DB{DB: conn}
}

func workerFixtureNode(t *testing.T, d *db.DB, expID int64, kind string, payload map[string]any) *db.Node {
	t.Helper()
	ts := d.Exploration(expID)
	id, err := ts.AddNode(kind, payload, 5, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := ts.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("read fixture node: node=%v err=%v", node, err)
	}
	return node
}

func TestWorkerOverviewKeepsDirectParentEvidenceAndLatestFindings(t *testing.T) {
	d := workerBudgetFixture(t)
	ts := d.Exploration(10)
	intent := workerFixtureNode(t, d, 10, db.KindIntent, map[string]any{"summary": "fixture intent", "asset_ids": []int64{42}})
	local := workerFixtureNode(t, d, 10, db.KindFact, map[string]any{"summary": "local parent", "detail": "retain full detail", "evidence": "retain exact evidence", "confidence": "observed"})
	inherited := workerFixtureNode(t, d, 20, db.KindFact, map[string]any{"summary": "inherited parent", "evidence": "source evidence"})
	findingParent := workerFixtureNode(t, d, 10, db.KindFinding, map[string]any{"summary": "older parent finding", "evidence": "parent PoC fixture"})
	hint := workerFixtureNode(t, d, 10, db.KindHint, map[string]any{"text": "not a fact parent"})
	unrelated := workerFixtureNode(t, d, 30, db.KindFact, map[string]any{"summary": "unrelated source"})
	for _, parent := range []*db.Node{local, inherited, findingParent, hint, unrelated} {
		if err := ts.Link(parent.ID, db.RelDerivedFrom, intent.ID); err != nil {
			t.Fatal(err)
		}
	}
	// An outgoing fact is not an upstream prerequisite.
	if err := ts.Link(intent.ID, db.RelYields, hint.ID); err != nil {
		t.Fatal(err)
	}
	var newest int64
	for i := 0; i < 12; i++ {
		node := workerFixtureNode(t, d, 10, db.KindFinding, map[string]any{"summary": fmt.Sprintf("finding %d", i), "evidence": "not in summary window"})
		newest = node.ID
		if err := ts.Link(intent.ID, db.RelYields, node.ID); err != nil {
			t.Fatal(err)
		}
	}
	data := NewToolSet(ts, "worker").workerGraphOverviewData(intent)
	parents := data["parent_facts"].([]*db.Node)
	if len(parents) != 3 || parents[0].ID != local.ID || parents[1].ID != inherited.ID || parents[2].ID != findingParent.ID {
		t.Fatalf("unexpected parents: %+v", parents)
	}
	if !reflect.DeepEqual(parents[0].Payload, local.Payload) || !reflect.DeepEqual(parents[2].Payload, findingParent.Payload) {
		t.Fatal("parent payload/evidence was changed")
	}
	if !parents[1].Inherited || parents[1].SourceTaskID != 2 {
		t.Fatalf("source provenance lost: %+v", parents[1])
	}
	findings := data["finding_list"].([]map[string]any)
	if len(findings) != 10 || findings[0]["id"] != newest || findings[9]["id"] != newest-9 {
		t.Fatalf("latest finding window=%+v", findings)
	}
	for _, finding := range findings {
		if len(finding) != 3 || finding["from_intent"] != intent.ID || finding["summary"] == nil {
			t.Fatalf("finding summary/lineage changed: %+v", finding)
		}
	}
	// Even if a future caller supplies planner-only fields, no such field may leak
	// into the worker, nor may rendering mutate the planner's map.
	for _, key := range []string{"goals", "hints", "edges", "recent_facts", "cold_digests", "cold_digests_more", "related_tasks", "coverage", "open_intents", "running_intents", "recent_done_intents", "task"} {
		data[key] = "planner-only sentinel"
	}
	before, _ := json.Marshal(data)
	rendered := renderWorkerGraphOverview(data)
	after, _ := json.Marshal(data)
	if string(before) != string(after) || strings.Contains(rendered, "planner-only sentinel") {
		t.Fatal("worker rendering leaked or mutated planner context")
	}
	jsonStart := strings.Index(rendered, `{"finding_list"`)
	var slim map[string]json.RawMessage
	if jsonStart < 0 || json.Unmarshal([]byte(rendered[jsonStart:]), &slim) != nil || len(slim) != 2 {
		t.Fatalf("expected exactly the two conservative context fields: %q", rendered)
	}
}

type workerBudgetProvider struct {
	calls   int
	respond func(int, llm.CompletionRequest) []llm.StreamEvent
}

func (p *workerBudgetProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		for _, event := range p.respond(p.calls, req) {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *workerBudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestWorkerTurnBudgetEntersSettlementAndPersistsFact(t *testing.T) {
	for _, keepWriting := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep_writing_%t", keepWriting), func(t *testing.T) {
			d := workerBudgetFixture(t)
			ts := d.Exploration(10)
			intent := workerFixtureNode(t, d, 10, db.KindIntent, map[string]any{"summary": "local budget fixture"})
			budget := db.DefaultAgentMaxTurns("worker")
			probeCalls := 0
			probe := actool.Build(actool.Spec{Name: "BudgetProbe", Schema: obj(map[string]any{}),
				Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					probeCalls++
					return actool.Text("local fixture observation"), nil
				},
			})
			provider := &workerBudgetProvider{}
			provider.respond = func(call int, req llm.CompletionRequest) []llm.StreamEvent {
				if call > budget+3 {
					t.Fatal("worker exceeded exploration + settlement budgets")
				}
				if call > budget {
					settling := false
					for _, msg := range req.Messages {
						settling = settling || msg.Role == llm.RoleUser && msg.Text() == settleWrapUpPrompt
					}
					if !settling {
						t.Fatal("turn limit did not inject the worker settlement prompt")
					}
					for _, tool := range req.Tools {
						if tool.Name == "Bash" {
							t.Fatal("Bash remained available during settlement")
						}
					}
					if call == budget+2 && !keepWriting {
						return []llm.StreamEvent{{Type: llm.SETextDelta, Text: "已写回本地 fixture 事实。"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
					}
				}
				name, input := "BudgetProbe", "{}"
				if call > budget {
					name, input = "record_fact", fmt.Sprintf(`{"intent_id":%d,"summary":"settled fixture %d","evidence":"local fixture observation","confidence":"observed"}`, intent.ID, call)
				}
				return []llm.StreamEvent{
					{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("fixture-%d", call), ToolName: name},
					{Type: llm.SEToolInputJSON, Text: input},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				}
			}
			worker := NewWorker(provider, "fixture", t.TempDir(), nil, 200_000, budget, probe)
			worker.SetConstraintInject(func() bool { return false })
			reason, writes, err := worker.Execute(t.Context(), "fixture", 1, nil, ts, intent, nil, nil, nil, nil)
			wantCalls, wantFacts := 62, 1
			if keepWriting {
				wantCalls, wantFacts = 63, 3
			}
			if err != nil || reason != harness.ReasonMaxTurns || probeCalls != 60 || provider.calls != wantCalls || writes.Facts != wantFacts {
				t.Fatalf("reason=%s err=%v probe=%d model_calls=%d writes=%+v", reason, err, probeCalls, provider.calls, writes)
			}
			facts, err := ts.ListByKind(db.KindFact, 10)
			if err != nil || len(facts) != wantFacts {
				t.Fatalf("settlement facts not persisted: facts=%+v err=%v", facts, err)
			}
			for _, fact := range facts {
				if !strings.Contains(string(fact.Payload), "local fixture observation") {
					t.Fatalf("settlement evidence lost: %s", fact.Payload)
				}
			}
			t.Logf("exploration_tool_turns=%d settlement_model_calls=%d persisted_facts=%d terminal=%s", probeCalls, provider.calls-probeCalls, len(facts), reason)
		})
	}
}

func TestTaskAgentSettlementDefaultsAndOverrides(t *testing.T) {
	previous, previousTask := WrapupMaxTurnsOverride, WrapupTaskTimeoutTurnsOverride
	t.Cleanup(func() { WrapupMaxTurnsOverride, WrapupTaskTimeoutTurnsOverride = previous, previousTask })
	WrapupMaxTurnsOverride, WrapupTaskTimeoutTurnsOverride = nil, nil
	for _, key := range []string{"worker", "planner", "mainagent"} {
		if got := wrapupSettlement(key, nil).MaxTurns; got != 3 {
			t.Fatalf("%s settlement=%d, want 3", key, got)
		}
		if got := wrapupSettlementForTask(key, nil, true).MaxTurns; got != 3 {
			t.Fatalf("%s timeout settlement=%d, want 3", key, got)
		}
	}
	WrapupMaxTurnsOverride = func(string) (int, bool) { return 5, true }
	WrapupTaskTimeoutTurnsOverride = func(string) (int, bool) { return 4, true }
	if wrapupSettlement("worker", nil).MaxTurns != 5 || wrapupSettlementForTask("worker", nil, true).MaxTurns != 4 {
		t.Fatal("explicit stored settlement overrides no longer take precedence")
	}
}
