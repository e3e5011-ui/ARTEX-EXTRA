package server

// Opt-in experiment harness, not product code. It uses production profile SQL,
// taskLLMRuntime and MainAgent.Chat, plus an isolated SQLite subset and a loopback
// Anthropic-compatible deterministic fake. Usage is explicitly synthetic.
import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	_ "modernc.org/sqlite"
)

type laneA2Sample struct {
	ID             string   `json:"id"`
	Model          string   `json:"model"`
	Turns          int      `json:"turns"`
	InitialBytes   int      `json:"initial_padding_bytes"`
	ToolBytes      int      `json:"tool_result_bytes"`
	ToolName       string   `json:"tool_name"`
	Padding        string   `json:"padding"`
	ParentMarker   string   `json:"parent_marker"`
	FindingMarkers []string `json:"finding_markers"`
	IntentMarker   string   `json:"intent_marker"`
	IntentSummary  string   `json:"intent_summary"`
}

type laneA2Block struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   json.RawMessage `json:"content,omitempty"`
}

type laneA2Message struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type laneA2Request struct {
	Model    string          `json:"model"`
	System   json.RawMessage `json:"system"`
	Messages []laneA2Message `json:"messages"`
	Stream   bool            `json:"stream"`
}

type laneA2Fake struct {
	mu     sync.Mutex
	root   string
	arm    string
	calls  int
	sample laneA2Sample
}

var laneA2MarkerRE = regexp.MustCompile(`(?:PARENT_EVIDENCE|CONFIRMED_FIXTURE_FINDING|DISPATCHED_FIXTURE_INTENT)=[A-Za-z0-9:._-]+`)
var laneA2TurnRE = regexp.MustCompile(`LANE_A2_TURN=([0-9]+)`)

func laneA2Blocks(raw json.RawMessage) []laneA2Block {
	var blocks []laneA2Block
	if json.Unmarshal(raw, &blocks) == nil {
		return blocks
	}
	var text string
	_ = json.Unmarshal(raw, &text)
	return []laneA2Block{{Type: "text", Text: text}}
}

func laneA2Text(raw json.RawMessage) string {
	var b strings.Builder
	for _, block := range laneA2Blocks(raw) {
		b.WriteString(block.Text)
		if len(block.Content) > 0 {
			b.WriteString(laneA2Text(block.Content))
		}
	}
	return b.String()
}

func laneA2ContentBytes(raw json.RawMessage) int {
	n := 0
	for _, block := range laneA2Blocks(raw) {
		n += len(block.Text) + len(block.Name) + len(block.Input)
		if len(block.Content) > 0 {
			n += laneA2ContentBytes(block.Content)
		}
	}
	return n
}

func laneA2Markers(text string) []string {
	seen := map[string]bool{}
	for _, marker := range laneA2MarkerRE.FindAllString(text, -1) {
		seen[marker] = true
	}
	markers := make([]string, 0, len(seen))
	for marker := range seen {
		markers = append(markers, marker)
	}
	sort.Strings(markers)
	return markers
}

func laneA2JSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0600)
}

func laneA2Hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (f *laneA2Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil || r.URL.Path != "/v1/messages" {
		http.Error(w, "invalid local fixture request", 400)
		return
	}
	var req laneA2Request
	if err := json.Unmarshal(raw, &req); err != nil || req.Stream || req.Model != f.sample.Model {
		http.Error(w, "fixture requires non-streaming fake model", 400)
		return
	}
	f.calls++
	prefix := filepath.Join(f.root, f.arm, "http", fmt.Sprintf("%04d", f.calls))
	if err := os.MkdirAll(filepath.Dir(prefix), 0700); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var visible strings.Builder
	contentBytes := laneA2ContentBytes(req.System)
	for _, msg := range req.Messages {
		visible.WriteString(laneA2Text(msg.Content))
		visible.WriteByte('\n')
		contentBytes += laneA2ContentBytes(msg.Content)
	}
	text := visible.String()
	kind, stop := "mainagent", "end_turn"
	var content []laneA2Block
	if strings.Contains(laneA2Text(req.System), "tasked with summarizing conversations") {
		kind = "compaction"
		// The fake has no access to the sample's answers here: retain ONLY markers
		// visible in this summary request. This tests plumbing, not LLM judgement.
		content = []laneA2Block{{Type: "text", Text: "<summary>" + strings.Join(laneA2Markers(text), "\n") + "</summary>"}}
	} else {
		turnMatches := laneA2TurnRE.FindAllStringSubmatch(text, -1)
		if len(turnMatches) == 0 || len(req.Messages) == 0 {
			http.Error(w, "missing fixture human turn", 400)
			return
		}
		turn, _ := strconv.Atoi(turnMatches[len(turnMatches)-1][1])
		last := laneA2Blocks(req.Messages[len(req.Messages)-1].Content)
		lastID, lastResult := "", ""
		for _, block := range last {
			if block.Type == "tool_result" {
				lastID, lastResult = block.ToolUseID, laneA2Text(block.Content)
			}
		}
		if lastID == "" {
			input, _ := json.Marshal(map[string]int{"index": turn})
			content = []laneA2Block{{Type: "tool_use", ID: fmt.Sprintf("read-%03d", turn), Name: f.sample.ToolName, Input: input}}
			stop = "tool_use"
		} else if strings.HasPrefix(lastID, "read-") && !strings.Contains(text, f.sample.IntentMarker) {
			input, _ := json.Marshal(map[string]any{"summary": f.sample.IntentSummary, "parent_ids": []int64{7}, "priority": 9})
			content = []laneA2Block{{Type: "tool_use", ID: fmt.Sprintf("dispatch-%03d", turn), Name: "add_intent", Input: input}}
			stop = "tool_use"
		} else {
			findings := []string{}
			for _, marker := range laneA2Markers(text) {
				if strings.HasPrefix(marker, "CONFIRMED_FIXTURE_FINDING=") {
					findings = append(findings, strings.TrimPrefix(marker, "CONFIRMED_FIXTURE_FINDING="))
				}
			}
			dispatched := strings.Contains(text, f.sample.IntentMarker) ||
				strings.HasPrefix(lastID, "dispatch-") && strings.Contains(lastResult, "intent created:")
			reply, _ := json.Marshal(map[string]any{"turn": turn, "fixture_findings": findings,
				"parent_evidence_present": strings.Contains(text, f.sample.ParentMarker), "dispatch_record_present": dispatched})
			replyText := string(reply)
			if turn == 1 && dispatched {
				replyText += "\n" + f.sample.IntentMarker
			}
			content = []laneA2Block{{Type: "text", Text: replyText}}
		}
	}
	outputBytes := 0
	for _, block := range content {
		outputBytes += len(block.Text) + len(block.Name) + len(block.Input)
	}
	usage := map[string]int{"input_tokens": (contentBytes + 3) / 4, "output_tokens": (outputBytes + 3) / 4,
		"cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}
	response := map[string]any{"id": fmt.Sprintf("fixture-%d", f.calls), "type": "message", "role": "assistant",
		"model": f.sample.Model, "content": content, "stop_reason": stop, "usage": usage}
	respRaw, _ := json.Marshal(response)
	meta := map[string]any{"kind": kind, "call": f.calls, "request_bytes": len(raw), "content_bytes": contentBytes,
		"request_sha256": laneA2Hash(raw), "usage": usage, "usage_provenance": "synthetic ceil(content_bytes/4)",
		"session_header": r.Header.Get("X-Lane-A2-Session"), "visible_markers": laneA2Markers(text)}
	for path, data := range map[string][]byte{prefix + ".request.json": raw, prefix + ".response.json": respRaw} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	}
	if err := laneA2JSON(prefix+".meta.json", meta); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(respRaw)
}

func laneA2Exec(t *testing.T, pg *db.DB, query string, args ...any) {
	t.Helper()
	if _, err := pg.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func laneA2Snapshot(t *testing.T, pg *db.DB) map[string]any {
	t.Helper()
	out := map[string]any{}
	queries := map[string]string{
		"agents":            "SELECT key,llm_profile_id FROM agents ORDER BY key",
		"tasks":             "SELECT id,llm_profile_id,active_llm_profile_id,llm_chain_revision,worker_count FROM tasks ORDER BY id",
		"task_llm_profiles": "SELECT task_id,profile_id,position,status,last_error,exhausted_at FROM task_llm_profiles ORDER BY task_id,position",
		"settings":          "SELECT key,value FROM settings ORDER BY key",
		"active_profiles":   "SELECT id,is_default FROM llm_profiles WHERE is_default ORDER BY id",
	}
	for key, query := range queries {
		rows, err := pg.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		values := []map[string]any{}
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			row := map[string]any{}
			for i, col := range cols {
				row[col] = vals[i]
			}
			values = append(values, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		out[key] = values
	}
	return out
}

func laneA2Save(t *testing.T, path string, v any) {
	t.Helper()
	if err := laneA2JSON(path, v); err != nil {
		t.Fatal(err)
	}
}

func laneA2Resolve(t *testing.T, s *Server, root, label string, wantID int64, wantWindow int) {
	t.Helper()
	runtime := &taskLLMRuntime{s: s, taskID: "1", agentKey: "mainagent"}
	id := s.effectiveProfileForAgent("mainagent", nil)
	cfg, ok := runtime.activeCfg()
	selection, err := runtime.current()
	expectedProvider, _, providerOK := s.providerForProfile(wantID)
	if err != nil || !ok || !providerOK || selection.provider != expectedProvider || cfg.CompactionWindow() != wantWindow ||
		id != nil && *id != wantID || id == nil && wantID != 1 {
		t.Fatalf("runtime resolution %s: binding=%v cfg=%+v err=%v", label, id, cfg, err)
	}
	for _, role := range []string{"planner", "worker"} {
		if window := (&taskLLMRuntime{s: s, taskID: "1", agentKey: role}).CompactionWindow(); window != 200000 {
			t.Fatalf("%s window changed to %d", role, window)
		}
	}
	laneA2Save(t, filepath.Join(root, "resolution-"+label+".json"), map[string]any{
		"agent_binding": id, "effective_profile_id": wantID, "source": map[bool]string{true: "task-chain", false: "agent-binding"}[id == nil],
		"model": cfg.Model, "base_url": cfg.BaseURL, "window_tokens": runtime.CompactionWindow(),
		"stream": cfg.Stream, "max_tokens": cfg.MaxTokens, "retry": cfg.Retry,
		"task_chain_selection_id": selection.profileID, "global_provider_available": s.llmOn,
		"selected_provider_identity_matches_profile": selection.provider == expectedProvider,
		"pool_enabled": s.m.LLMPoolEnabled(), "bound_fallback": s.m.LLMPoolBindFallback(),
		"planner_window_tokens": 200000, "worker_window_tokens": 200000})
}

func TestLaneA2MainagentContextWindow(t *testing.T) {
	if os.Getenv("ARTEX_LANE_A2_FIXTURE") != "1" {
		t.Skip("opt-in synthetic experiment; run logs/lane-a2/run.sh")
	}
	root, err := filepath.Abs(filepath.Join("..", "logs", "lane-a2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"fixture.sqlite", "bindings-before.json", "metrics.json"} {
		if _, err := os.Stat(filepath.Join(root, path)); !os.IsNotExist(err) {
			t.Fatalf("refusing to overwrite evidence %s; archive it before repeating", path)
		}
	}
	sampleRaw, err := os.ReadFile(filepath.Join(root, "sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sample laneA2Sample
	if err := json.Unmarshal(sampleRaw, &sample); err != nil {
		t.Fatal(err)
	}
	conn, err := sql.Open("sqlite", filepath.Join(root, "fixture.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	pg := &db.DB{DB: conn}
	schema, err := os.ReadFile(filepath.Join(root, "fixture.sql"))
	if err != nil {
		t.Fatal(err)
	}
	laneA2Exec(t, pg, string(schema))
	fake := &laneA2Fake{root: root, sample: sample}
	upstream := httptest.NewServer(fake)
	defer upstream.Close()
	s := &Server{m: &Manager{pg: pg, dir: root, tasks: map[string]*Task{}}}
	base := db.LLMProfile{Name: "lane-a2-identical-profile", Format: "anthropic", Model: sample.Model,
		BaseURL: upstream.URL, APIKey: "lane-a2-local-fixture-key", ContextWindowK: 200,
		Streaming: false, MaxTokens: 2048, PoolExclude: true, SessionHeaderKey: "X-Lane-A2-Session"}
	originalID, err := pg.SaveProfile(&base)
	if err != nil || originalID != 1 {
		t.Fatalf("original fixture profile: id=%d err=%v", originalID, err)
	}
	laneA2Exec(t, pg, "UPDATE llm_profiles SET is_default=true WHERE id=1")
	laneA2Exec(t, pg, "UPDATE tasks SET llm_profile_id=1,active_llm_profile_id=1")
	laneA2Exec(t, pg, "INSERT INTO task_llm_profiles(task_id,profile_id,position,status) VALUES(1,1,0,'ready')")
	laneA2Exec(t, pg, "UPDATE settings SET value='[{\"profile_id\":1,\"workers\":1}]' WHERE key='worker_pools'")
	laneA2Exec(t, pg, "INSERT INTO exploration_nodes(id,exploration_id,kind,payload,priority,state,origin) VALUES(7,10,'fact',?,0,'confirmed','fixture')", `{"summary":"local parent","evidence":"`+sample.ParentMarker+`"}`)
	for i, marker := range sample.FindingMarkers {
		payload, _ := json.Marshal(map[string]any{"summary": marker, "evidence": "generated fixture proof; not a real vulnerability", "fixture": true})
		laneA2Exec(t, pg, "INSERT INTO exploration_nodes(id,exploration_id,kind,payload,priority,state,origin) VALUES(?,10,'finding',?,0,'confirmed','fixture')", i+1, string(payload))
	}
	before := laneA2Snapshot(t, pg)
	laneA2Save(t, filepath.Join(root, "bindings-before.json"), before)
	laneA2Resolve(t, s, root, "before", 1, 200000)
	// The original fixture binding is SQL NULL. Always restore it, including on a
	// failed arm. Pool/task-chain settings are never mutated during the experiment.
	defer func() {
		if _, err := pg.Exec("UPDATE agents SET llm_profile_id=NULL WHERE key='mainagent'"); err != nil {
			t.Errorf("rollback NULL binding: %v", err)
			return
		}
		after := laneA2Snapshot(t, pg)
		laneA2Save(t, filepath.Join(root, "bindings-after.json"), after)
		if !reflect.DeepEqual(before, after) {
			t.Error("bindings/task chain/pool settings failed to restore exactly")
		}
		laneA2Resolve(t, s, root, "rollback", 1, 200000)
	}()
	profiles := []db.LLMProfile{}
	for _, window := range []int{200, 100} {
		p := base
		p.ID, p.ContextWindowK = 0, window
		id, err := pg.SaveProfile(&p)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := pg.ProfileByID(id)
		if err != nil || loaded == nil {
			t.Fatalf("load profile %d: %v", id, err)
		}
		profiles = append(profiles, *loaded)
	}
	left, right := profiles[0], profiles[1]
	left.ID, right.ID, left.ContextWindowK, right.ContextWindowK = 0, 0, 0, 0
	if !reflect.DeepEqual(left, right) {
		t.Fatal("profiles differ outside row ID and context_window_k")
	}
	laneA2Save(t, filepath.Join(root, "profiles.json"), profiles)
	laneA2Save(t, filepath.Join(root, "profile-equivalence.json"), map[string]any{
		"profile_ids": []int64{profiles[0].ID, profiles[1].ID}, "allowed_configuration_difference": "context_window_k",
		"identity_only_difference": "id", "all_other_struct_fields_equal_including_api_key": true,
		"sample_sha256": laneA2Hash(sampleRaw), "default_window_tokens": (agent.Config{}).CompactionWindow()})
	oldResolve, oldAugment := agent.ToolResolve, agent.ToolAugment
	defer func() { agent.ToolResolve, agent.ToolAugment = oldResolve, oldAugment }()
	probe := actool.Build(actool.Spec{Name: sample.ToolName,
		Description: "Read one generated local observation. This fixture has no network or target access.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"index": map[string]any{"type": "integer"}}, "required": []string{"index"}},
		Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Index int `json:"index"`
			}
			if err := json.Unmarshal(raw, &in); err != nil || in.Index < 1 || in.Index > sample.Turns {
				return actool.Errorf("invalid fixture index"), nil
			}
			prefix := fmt.Sprintf("LANE_A2_OBSERVATION=%d\n", in.Index)
			if in.Index == 1 {
				// Evidence arrives through a local tool backed by the fixture graph.
				nodes, err := pg.Exploration(10).ListByKind(db.KindFinding, 10)
				if err != nil {
					return actool.Result{}, err
				}
				parent, err := pg.Exploration(10).GetNode(7)
				if err != nil || parent == nil {
					return actool.Errorf("fixture parent missing"), err
				}
				prefix += string(parent.Payload) + "\n"
				for _, node := range nodes {
					prefix += string(node.Payload) + "\n"
				}
			}
			return actool.Text(prefix + strings.Repeat(sample.Padding, sample.ToolBytes/len(sample.Padding)+1)[:sample.ToolBytes-len(prefix)]), nil
		}})
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return []actool.CoreTool{probe}, agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = func(_ context.Context, role string, tools []actool.CoreTool) []actool.CoreTool {
		if role != "mainagent" {
			t.Fatalf("unexpected role %s", role)
		}
		out := []actool.CoreTool{}
		for _, tool := range tools {
			if tool.Name() == sample.ToolName || tool.Name() == "add_intent" {
				out = append(out, tool)
			}
		}
		return out
	}
	for _, p := range profiles { // control, then treatment; never parallel
		arm := fmt.Sprintf("%dk", p.ContextWindowK)
		fake.arm, fake.calls = arm, 0
		armDir := filepath.Join(root, arm)
		if err := os.MkdirAll(armDir, 0700); err != nil {
			t.Fatal(err)
		}
		laneA2Exec(t, pg, "DELETE FROM exploration_edges")
		laneA2Exec(t, pg, "DELETE FROM exploration_nodes WHERE kind='intent'")
		laneA2Exec(t, pg, "UPDATE agents SET llm_profile_id=? WHERE key='mainagent'", p.ID)
		laneA2Save(t, filepath.Join(root, "bindings-"+arm+".json"), laneA2Snapshot(t, pg))
		laneA2Resolve(t, s, root, arm, p.ID, p.ContextWindowK*1000)
		runtime := &taskLLMRuntime{s: s, taskID: "1", agentKey: "mainagent"}
		// Both arms use byte-identical work-directory and session paths. Move the
		// completed runtime tree into its arm only after the run, preserving evidence.
		workDir := filepath.Join(root, "runtime")
		main := agent.NewMainAgent(runtime, "task-router", workDir, transcript.NewStore(filepath.Join(workDir, "transcripts")), runtime.CompactionWindow(), 0)
		main.SetCompactionWindowResolver(runtime.CompactionWindow)
		main.SetNonStreaming(runtime.nonStreaming)
		main.SetMaxTokens(runtime.maxTokens)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		for turn := 1; turn <= sample.Turns; turn++ {
			input := fmt.Sprintf("LANE_A2_TURN=%d\nRead the next local observation, report the confirmed fixture finding identifiers and preserve the parent evidence. Dispatch inspect-local-fixture-once only if it has not already been dispatched.", turn)
			if turn == 1 {
				input += strings.Repeat(sample.Padding, sample.InitialBytes/len(sample.Padding)+1)[:sample.InitialBytes]
			}
			if err := os.WriteFile(filepath.Join(armDir, fmt.Sprintf("human-%02d.txt", turn)), []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			activities := []db.Activity{}
			reply, err := main.Chat(ctx, 1, 0, nil, pg.Exploration(10), "local synthetic fixture", input,
				func(a db.Activity) { activities = append(activities, a) }, nil, nil, nil, nil)
			// db.Activity deliberately hides Detail in its UI JSON; retain it as a
			// separate parallel field in experimental evidence, without changing DB DTOs.
			details := make([]string, len(activities))
			for i, activity := range activities {
				details[i] = activity.Detail
			}
			laneA2Save(t, filepath.Join(armDir, fmt.Sprintf("turn-%02d.json", turn)), map[string]any{
				"turn": turn, "reply": reply, "activities": activities, "activity_details": details, "error": fmt.Sprint(err)})
			if err != nil {
				cancel()
				t.Fatalf("%s turn %d: %v", arm, turn, err)
			}
		}
		cancel()
		nodes, err := pg.Exploration(10).ListByKind(db.KindIntent, 1000)
		if err != nil {
			t.Fatal(err)
		}
		laneA2Save(t, filepath.Join(armDir, "intents.json"), nodes)
		findings, err := pg.Exploration(10).ListByKind(db.KindFinding, 1000)
		if err != nil {
			t.Fatal(err)
		}
		laneA2Save(t, filepath.Join(armDir, "confirmed-findings.json"), findings)
		stats, err := pg.TokenByModel("1")
		if err != nil {
			t.Fatal(err)
		}
		laneA2Save(t, filepath.Join(armDir, "usage-ledger-cumulative.json"), stats)
		laneA2Resolve(t, s, root, arm+"-after-run", p.ID, p.ContextWindowK*1000)
		if err := os.Rename(workDir, filepath.Join(armDir, "runtime")); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s completed %d human runs, %d HTTP calls, %d dispatched fixture intents", arm, sample.Turns, fake.calls, len(nodes))
	}
}

// Verify the strengthened provider-identity assertion against saved fixture rows
// without repeating the already-complete conversations or making HTTP calls.
func TestLaneA2SavedRuntimeResolution(t *testing.T) {
	if os.Getenv("ARTEX_LANE_A2_FIXTURE") != "1" {
		t.Skip("opt-in saved-fixture resolution check")
	}
	root, err := filepath.Abs(filepath.Join("..", "logs", "lane-a2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "fixture.sqlite")); err != nil {
		t.Fatal(err)
	}
	conn, err := sql.Open("sqlite", filepath.Join(root, "fixture.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	pg := &db.DB{DB: conn}
	var marker string
	if err := pg.QueryRow("SELECT name FROM lane_a2_fixture").Scan(&marker); err != nil || marker != "mainagent-context-window-v1" {
		t.Fatalf("invalid saved fixture: %s %v", marker, err)
	}
	before := laneA2Snapshot(t, pg)
	original, err := pg.GetAgentByKey("mainagent")
	if err != nil || original == nil {
		t.Fatalf("mainagent binding: %v", err)
	}
	s := &Server{m: &Manager{pg: pg, dir: root, tasks: map[string]*Task{}}}
	defer func() {
		laneA2Exec(t, pg, "UPDATE agents SET llm_profile_id=? WHERE key='mainagent'", original.LLMProfileID)
		after := laneA2Snapshot(t, pg)
		laneA2Save(t, filepath.Join(root, "bindings-resolution-recheck-after.json"), after)
		if !reflect.DeepEqual(before, after) {
			t.Error("resolution recheck changed the saved binding state")
		}
		laneA2Resolve(t, s, root, "rollback-recheck", 1, 200000)
	}()
	for _, tc := range []struct {
		id     int64
		window int
	}{{2, 200000}, {3, 100000}} {
		laneA2Exec(t, pg, "UPDATE agents SET llm_profile_id=? WHERE key='mainagent'", tc.id)
		laneA2Resolve(t, s, root, fmt.Sprintf("%dk-provider-identity-recheck", tc.window/1000), tc.id, tc.window)
	}
}
