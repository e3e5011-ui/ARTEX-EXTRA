package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 「操作员指令(directives)」的人工 CRUD —— Patch Set B4 的第一类公民式操舵通道。
//
// 与约束(constraints)的区别是产品决策级的，不是措辞级的：
//   - 约束 = 边界(allow/deny)：说"不许做什么"；增删改【不】通知 planner，下一轮自然读库。
//   - 指令 = 正向要求：说"这一场要怎么打"("重点打认证绕过"、"worker 以安全为由拒绝时
//     换模型重派、不要收束任务")；每轮都注入 planner 与 worker 的系统提示(常开，不受
//     约束注入开关影响)，且【新增/修改即唤醒 planner】，让重规划立刻从被纠正的状态开始。
//
// 存储复用 constraints 的那一套形状(task_directives 表，按 exploration_id 级联)，
// 见 db/exploration_operator.go。每个变更 handler 都走 beginTaskOperation/decInflight。

// listDirectives 返回本任务的全部操作员指令(active 在前)。
func (s *Server) listDirectives(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rows, err := t.Store.ListDirectives()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"directives": directiveDTOs(rows)})
}

// addDirective 人工新增一条指令 → 唤醒 planner → 复活任务(与目标新增同一套"复活"语义:
// 操作员刚下了新要求,任务不该还躺在终态里)。
func (s *Server) addDirective(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法新增指令")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "指令内容不能为空")
		return
	}
	id, err := t.Store.AddDirective(text, db.OriginOperator)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 指令是常开注入的正向要求 → 必须立刻唤醒 planner(这正是它与约束的分水岭)。
	t.NotifyHint([]string{"操作员指令：" + text})
	s.reviveTask(t)
	writeJSON(w, 200, DirectiveDTO{ID: strconv.FormatInt(id, 10), Text: text, Active: true, Origin: db.OriginOperator})
}

// editDirective 人工修改一条指令(正文 + 是否生效)。同样唤醒 planner。
func (s *Server) editDirective(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法修改指令")
		return
	}
	defer s.engine.decInflight(t.ID)

	did, err := strconv.ParseInt(r.PathValue("did"), 10, 64)
	if err != nil || did <= 0 {
		writeErr(w, 400, "bad directive id")
		return
	}
	var body struct {
		Text   string `json:"text"`
		Active *bool  `json:"active"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "指令内容不能为空")
		return
	}
	active := true // 未显式传 active 视为保持生效
	if body.Active != nil {
		active = *body.Active
	}
	if err := t.Store.UpdateDirective(did, text, active); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if active {
		t.NotifyHint([]string{"操作员指令(已修改)：" + text})
	} else {
		t.Notify()
	}
	writeJSON(w, 200, DirectiveDTO{ID: strconv.FormatInt(did, 10), Text: text, Active: active, Origin: db.OriginOperator})
}

// deleteDirective 人工删除一条指令。删除只 Notify(不另发提示文本),planner 下轮按
// 【剩余】指令重新规划。
func (s *Server) deleteDirective(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法删除指令")
		return
	}
	defer s.engine.decInflight(t.ID)

	did, err := strconv.ParseInt(r.PathValue("did"), 10, 64)
	if err != nil || did <= 0 {
		writeErr(w, 400, "bad directive id")
		return
	}
	if err := t.Store.DeleteDirective(did); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.Notify()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// directiveDTOs converts db rows to the frontend shape.
func directiveDTOs(in []db.Directive) []DirectiveDTO {
	out := make([]DirectiveDTO, 0, len(in))
	for _, d := range in {
		out = append(out, DirectiveDTO{
			ID:     strconv.FormatInt(d.ID, 10),
			Text:   d.Text,
			Active: d.Active,
			Origin: d.Origin,
			TS:     rfc3339(d.CreatedAt),
		})
	}
	return out
}
