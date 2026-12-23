package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// watcher 第三方审计触发(一期:只上报不干预)。阈值触发、平时零成本:
//   - 规划者申报探尽 → 复核申报是否成立(每个申报只审一次);
//   - 每完成 50 个意图 → 例行全局审计;
//   - 连续 ≥12 个已结束意图无 finding,且距上次审计又完成 ≥25 个 → 边际收益审计。
//
// 裁决落图(hint 节点 type=watcher_verdict)+活动流上报,人决定是否采纳。
const (
	watcherEveryFinished   = 50
	watcherStreakThreshold = 12
	watcherStreakCooldown  = 25
)

func (e *Engine) maybeWatcherAudit(ctx context.Context, t *Task) {
	if e.watcherResolve == nil || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	finished, err := t.Store.CountFinishedIntents()
	if err != nil {
		return
	}
	decl, declActive, _ := t.Store.PlannerExhausted()
	var lastFinished int
	var lastDeclID int64
	if last, err := t.Store.LastWatcherVerdict(); err == nil && last != nil {
		var p map[string]any
		if json.Unmarshal(last.Payload, &p) == nil {
			if v, ok := p["finished_at_audit"].(float64); ok {
				lastFinished = int(v)
			}
			if v, ok := p["declaration_id"].(float64); ok {
				lastDeclID = int64(v)
			}
		}
	}
	var trigger string
	var declID int64
	switch {
	case declActive && decl != nil && decl.ID != lastDeclID:
		declID = decl.ID
		trigger = fmt.Sprintf("规划者申报探尽(申报节点 #%d),复核申报是否成立:covered 证据是否扎实、remaining 低价值判断是否成立、有没有漏掉的值得派的方向。申报内容见 graph_overview 的 planner_exhausted 与 hints。", decl.ID)
	case finished >= watcherEveryFinished && finished/watcherEveryFinished > lastFinished/watcherEveryFinished:
		trigger = fmt.Sprintf("已结束意图达 %d 个(每 %d 个例行审计),做全局方向审计:目标逼近度、边际收益、覆盖盲区、重复浪费。", finished, watcherEveryFinished)
	default:
		if ys, err := t.Store.IntentYieldStats(30); err == nil {
			if streak, ok := ys["consecutive_no_finding"].(int); ok &&
				streak >= watcherStreakThreshold && finished-lastFinished >= watcherStreakCooldown {
				trigger = fmt.Sprintf("连续 %d 个已结束意图无 finding,边际收益审计:方向是否已枯竭、是否该纠偏或申报探尽。", streak)
			}
		}
	}
	if trigger == "" {
		return
	}
	e.runWatcherAudit(ctx, t, trigger, finished, declID)
}

// runWatcherAudit 单飞启动一轮审计;已有审计在跑返回 false。
func (e *Engine) runWatcherAudit(ctx context.Context, t *Task, trigger string, finished int, declID int64) bool {
	if e.watcherResolve == nil {
		return false
	}
	if _, loaded := e.watcherRunning.LoadOrStore(t.ID, true); loaded {
		return false // 单飞:上一轮审计还没结束
	}
	watcher := e.watcherResolve(t)
	if watcher == nil {
		e.watcherRunning.Delete(t.ID)
		return false
	}
	go func() {
		defer e.watcherRunning.Delete(t.ID)
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		ectx := e.execContextFor(ctx, t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		log.Printf("[watcher] task %s 审计触发: %s", t.ID, trigger)
		e.BeginLLMCall(t.ID)
		verdict, summary, err := watcher.Audit(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, trigger, finished, declID, emit)
		e.EndLLMCall(t.ID)
		if err != nil {
			log.Printf("[watcher] task %s 审计失败: %v", t.ID, err)
			return
		}
		log.Printf("[watcher] task %s 裁决 %s: %s", t.ID, verdict, summary)
		e.emitActivity(t, db.Activity{Worker: "watcher", Kind: "text",
			Summary: "第三方审计裁决 " + summary})
	}()
	return true
}

// watcherChat 人在 watcher 会话里提问 → 手动触发一轮审计,问题作为审计重点。
// 提问先落活动流(worker=watcher),审计过程与裁决同会话可见。
func (s *Server) watcherChat(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var body struct {
		Message string `json:"message"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	msg := strings.TrimSpace(body.Message)
	if msg == "" {
		msg = "做一次全局方向审计:目标逼近度、边际收益、覆盖盲区、重复浪费。"
	}
	finished, _ := t.Store.CountFinishedIntents()
	trigger := "人手动提问:「" + msg + "」请针对这个问题做全局审计,结论引证据,最后 submit_verdict 裁决。"
	if !s.engine.runWatcherAudit(s.ctx, t, trigger, finished, 0) {
		writeErr(w, 409, "watcher 正在审计中,等本轮裁决出来再问")
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "watcher", Kind: "user", Summary: msg, Detail: msg})
	writeJSON(w, 200, map[string]any{"ok": true})
}
