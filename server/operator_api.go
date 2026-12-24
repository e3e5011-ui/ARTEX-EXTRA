package server

import (
	"encoding/json"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 操作员直控(operator direct control)接口 —— 权限【高于】主 agent 对话的人工入口。
// 主 agent 的 add_intent/set_goals 是"让 agent 代为下发";这里是操作员直接改探索图本身,
// 且改完的节点带 origin='operator' + locked=true,agent 侧工具不得再改写或删除。
//
// 本文件只建缺口,不重建已有能力：目标 CRUD 在 goals_api.go、约束 CRUD 在 constraints_api.go、
// 意图 pause/resume/cancel/rerun/messages 在 task_control.go。这里补的是：
//   B1 PATCH  /api/tasks/{id}/intents/{iid}                改写意图方向(payload summary)
//   B2 POST   /api/tasks/{id}/intents                      人工直投意图(origin=operator)
//   B3 PATCH  /api/tasks/{id}/facts/{fid}                  改写/复活/检疫一条事实
//      DELETE /api/tasks/{id}/facts/{fid}                  硬删一条事实(级联边/锚点)
//   B5 POST   /api/tasks/{id}/intents/{iid}/context/trim   重跑前的上下文外科手术
//
// 每个变更 handler 都走 beginTaskOperation/decInflight,避免与任务删除竞态
// (与目标/约束/意图 CRUD 完全一致),并在落库后唤醒 planner,让重规划立刻从
// 【已被纠正】的状态重新开始 —— 这是 B 组的第二条贯穿原则。

// operatorIntentEditableStates are the intent states an operator may rewrite. A
// running intent is excluded: its direction is already inside a live worker's
// prompt, so rewriting the row would leave the two disagreeing. Pause it first.
var operatorIntentEditableStates = map[string]bool{
	"open": true, "paused": true, "blocked": true, "exhausted": true,
}

// editIntent (B1) rewrites an intent's one-sentence direction. Modeled on editGoal:
// 改库 → 唤醒 planner → 复活任务,让规划者据新方向继续。The node becomes
// operator-owned (origin='operator', locked=true) so no agent-side tool can undo it.
func (s *Server) editIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法修改意图")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var body struct {
		Summary string `json:"summary"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	summary := strings.TrimSpace(body.Summary)
	if summary == "" {
		writeErr(w, 400, "意图方向不能为空")
		return
	}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindIntent {
		writeErr(w, 404, "意图不存在")
		return
	}
	if !operatorIntentEditableStates[node.State] {
		writeErr(w, 409, "仅 open/paused/blocked/exhausted 的意图可以修改方向;运行中的请先暂停")
		return
	}
	oldSummary := intentSummaryOf(node)
	if err := t.Store.UpdateIntentPayload(iid, summary, true); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 用 cancelled 以外的通道说不清"方向被改了",所以借 goal_edited 的 old→new 形状：
	// planner 下一轮会读到"由 X 变为 Y",据此调整而不是重复派旧方向。
	t.NotifyGoalEdited(oldSummary, summary)
	s.reviveTask(t) // 与目标编辑一致:把已完成/暂停的任务拉回运行态据新方向继续
	updated, _ := t.Store.GetNode(iid)
	if updated == nil {
		writeErr(w, 500, "意图更新后读取失败")
		return
	}
	log.Printf("[operator] task %s 意图 #%d 方向已改写(locked)", t.ID, iid)
	writeJSON(w, 200, taskNodeDTO(updated))
}

// addOperatorIntent (B2) injects an intent written by the operator directly into the
// frontier — no planner round in between. AddIntent already takes an origin, so this
// passes origin="operator" (and locks the node). Priority defaults high: an
// operator's direction should not queue behind machine-generated ones.
func (s *Server) addOperatorIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法新增意图")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		Summary  string  `json:"summary"`
		Priority int     `json:"priority"`
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	summary := strings.TrimSpace(body.Summary)
	if summary == "" {
		writeErr(w, 400, "意图方向不能为空")
		return
	}
	payload := map[string]any{"summary": summary, "expected_gain": "操作员直投", "basis": "操作员直投"}
	if len(body.AssetIDs) > 0 {
		payload["asset_ids"] = body.AssetIDs
	}
	id, err := t.Store.AddOperatorIntent(payload, body.Priority, body.AssetIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 和 planner 的 add_intent 一样挂到任务根事实下,血缘不断。
	if of, _ := t.Store.OriginFactID(); of > 0 && id > 0 {
		_ = t.Store.Link(of, db.RelSpawns, id)
	}
	t.Notify()      // 图变了 → 唤醒 planner(新意图本身由 worker 领,planner 据它重判覆盖)
	s.reviveTask(t) // 已完成/暂停的任务拉回运行态,让 worker 真的领到这条
	node, _ := t.Store.GetNode(id)
	if node == nil {
		writeErr(w, 500, "意图写入后读取失败")
		return
	}
	log.Printf("[operator] task %s 直投意图 #%d(locked)", t.ID, id)
	writeJSON(w, 200, taskNodeDTO(node))
}

// editFact (B3) rewrites a fact the operator judges wrong or poisoned
// (summary/detail/evidence/confidence), and can flip it between confirmed and
// dismissed — which is how a quarantined refusal-fact gets revived, or a bad one
// gets taken out of the planner's view without losing its lineage.
func (s *Server) editFact(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法修改事实")
		return
	}
	defer s.engine.decInflight(t.ID)

	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil || fid <= 0 {
		writeErr(w, 400, "bad fact id")
		return
	}
	var body struct {
		Summary    string `json:"summary"`
		Detail     string `json:"detail"`
		Evidence   string `json:"evidence"`
		Confidence string `json:"confidence"`
		State      string `json:"state"` // confirmed | dismissed（空=不改）
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	node, err := t.Store.GetNode(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindFact {
		writeErr(w, 404, "事实不存在")
		return
	}
	state := strings.TrimSpace(strings.ToLower(body.State))
	if state != "" && state != "confirmed" && state != db.StateFactDismissed {
		writeErr(w, 400, "state 必须是 confirmed 或 dismissed")
		return
	}
	if err := t.Store.UpdateFactPayload(fid,
		strings.TrimSpace(body.Summary), strings.TrimSpace(body.Detail),
		strings.TrimSpace(body.Evidence), strings.TrimSpace(body.Confidence),
		state, true); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.Notify() // 事实是规划的输入:改了就让 planner 据【纠正后】的图重新判断
	updated, _ := t.Store.GetNode(fid)
	if updated == nil {
		writeErr(w, 500, "事实更新后读取失败")
		return
	}
	log.Printf("[operator] task %s 事实 #%d 已改写(locked)", t.ID, fid)
	writeJSON(w, 200, taskNodeDTO(updated))
}

// deleteFact (B3) hard-deletes a fact (edges + anchors cascade). Use it for a fact
// that should never have existed; prefer PATCH state=dismissed when the lineage is
// still worth keeping. Wakes the planner — a removed premise can invalidate the
// directions derived from it.
func (s *Server) deleteFact(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法删除事实")
		return
	}
	defer s.engine.decInflight(t.ID)

	fid, err := strconv.ParseInt(r.PathValue("fid"), 10, 64)
	if err != nil || fid <= 0 {
		writeErr(w, 400, "bad fact id")
		return
	}
	if err := t.Store.DeleteFact(fid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.Notify()
	log.Printf("[operator] task %s 事实 #%d 已删除", t.ID, fid)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// trimIntentContext (B5) is context surgery: it drops turns from an intent's
// persisted transcript BEFORE a rerun, so the operator can cut out what derailed the
// run instead of resuming into it. It exposes the internal scrubRefusalTranscript
// machinery as an operator-driven trim.
//
// selector:
//   - "refusals" (default) — rewrite every assistant refusal record to the
//     placeholder. Exactly what the engine does on a refusal settle, on demand.
//   - "last-assistant" — rewrite only the LAST assistant record.
//
// 故意保守：只【改写内容为占位】、不删除记录行。transcript 是带 uuid/parent 链的
// JSONL，删掉中间一行会把链断开，resume 时整段上下文作废；改写内容则保持链完整。
// 范围删除(record range)同理有风险，未实现 —— 见 docs 的 TODO。
func (s *Server) trimIntentContext(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法修剪上下文")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var body struct {
		Selector string `json:"selector"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body) // 空 body 合法:默认 refusals
	selector := strings.TrimSpace(strings.ToLower(body.Selector))
	if selector == "" {
		selector = "refusals"
	}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindIntent {
		writeErr(w, 404, "意图不存在")
		return
	}
	if node.State == "running" {
		writeErr(w, 409, "运行中的意图不能修剪上下文;请先暂停或终止")
		return
	}
	if s.m == nil || s.m.dir == "" || t.Store == nil {
		writeErr(w, 500, "取不到 transcript 目录")
		return
	}
	path := filepath.Join(s.m.dir, "transcripts",
		agent.WorkerSessionID(t.Store.ID(), iid)+".jsonl")
	var n int
	switch selector {
	case "refusals":
		n, err = scrubRefusalTranscript(path)
	case "last-assistant":
		n, err = scrubLastAssistantTranscript(path)
	default:
		writeErr(w, 400, "selector 必须是 refusals 或 last-assistant")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[operator] task %s 意图 #%d transcript 修剪(%s)：%d 条已改写为占位", t.ID, iid, selector, n)
	writeJSON(w, 200, map[string]any{"ok": true, "selector": selector, "scrubbed": n})
}
