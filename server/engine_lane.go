package server

// 混合车道的引擎接线(见 docs/HYBRID_DETERMINISTIC_LANE_20261224.md §5)。
//
// 原则：默认路径(lane=="ai")一个字节都不改。worker 池的取意图逻辑只多一个分叉——
// 意图 payload 里 lane=="deterministic" 时，派 RuleWorker(0 token)而不是 LLM Worker；
// RuleWorker 给出升级裁决时，把意图翻回 AI 车道、退回 open 让 LLM worker 接手，并沿用
// 既有的 NotifyDone 唤醒路径叫醒规划者。

import (
	"context"
	"errors"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/playbooks/execplaybook"
)

// HybridSeed 是模板规划者的任务级接线：返回这个任务要播种的目标与资产。
// ok=false 表示该任务不播种(默认)，于是行为与本补丁之前完全一致。
type HybridSeed func(t *Task) (baseURL string, assetIDs []int64, ok bool)

// SetHybridSeed 开启模板规划者(0 token 播种)。不调用 = 关闭。
func (e *Engine) SetHybridSeed(fn HybridSeed) { e.hybridSeed = fn }

// SetRuleWorkerResolver 覆盖确定性执行者的构造方式(默认按 Manager 的代理设置自建)。
func (e *Engine) SetRuleWorkerResolver(fn func(t *Task) *agent.RuleWorker) { e.ruleResolve = fn }

// seedTemplateIntents 在任务启动时播种确定性侦察意图。失败只记日志：播种是优化，
// 不是任务能否开跑的前提。
func (e *Engine) seedTemplateIntents(t *Task) {
	if e.hybridSeed == nil {
		return
	}
	base, assetIDs, ok := e.hybridSeed(t)
	if !ok {
		return
	}
	ids, err := agent.SeedTemplateIntents(t.Store, execplaybook.LoadExec(), base, assetIDs, nil, 0)
	if err != nil {
		log.Printf("[hybrid] task %s 模板播种失败: %v", t.ID, err)
		return
	}
	if len(ids) > 0 {
		log.Printf("[hybrid] task %s 模板规划者播种 %d 条确定性意图(0 token): %v", t.ID, len(ids), ids)
	}
}

// ruleWorkerFor 解析本任务的确定性执行者。默认实现复用 Manager 的记录代理与 CA，
// 所以剧本的探测与 worker 的 curl 走同一条出口、同样被留痕。
func (e *Engine) ruleWorkerFor(t *Task) *agent.RuleWorker {
	if e.ruleResolve != nil {
		return e.ruleResolve(t)
	}
	env := &execplaybook.Env{
		Fetch: execplaybook.NewHTTPFetcher(execplaybook.FetcherOptions{
			ProxyURL:   e.m.ProxyAddr(),
			CACertPath: e.m.ProxyCACert(),
			Timeout:    20 * time.Second,
		}),
		Logf: func(format string, args ...any) { log.Printf(format, args...) },
	}
	return agent.NewRuleWorker(execplaybook.LoadExec(), env)
}

// runRuleIntent 执行并结算一条已领取(state=running)的确定性意图。它是 runIntent 在
// 确定性车道上的对应物：同样负责终态落库与规划者唤醒，但不碰 LLM、不做重试退避
// (确定性执行没有 model_error 这种失败形态)。调用方已持有 task-operation 额度。
func (e *Engine) runRuleIntent(ctx context.Context, t *Task, name string, intent *db.Node) bool {
	e.stampFirstRun(t)
	e.touch(t.ID)
	rw := e.ruleWorkerFor(t)
	if rw == nil { // 没有确定性执行者可用：退回 AI 车道，别把意图卡在 running
		e.demoteToAI(t, intent.ID, "确定性执行者不可用")
		return true
	}
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false)
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[rule %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	if err := e.m.StartTaskRunSegment(t.ID); err != nil {
		log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	run, err := rw.Execute(ectx, name, taskID, e.m.assets, t.Store, intent, emit)
	if err != nil {
		log.Printf("[rule %s] task %s 意图 #%d 确定性执行出错: %v", name, t.ID, intent.ID, err)
	}

	// 任务被暂停/删除/终止时的结算与 LLM 车道保持一致：能回 open 的回 open，等恢复再跑。
	if ectx.Err() != nil && (taskExecutionPaused(context.Cause(ectx)) || errors.Is(ectx.Err(), context.Canceled)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[rule %s] task %s 意图 #%d 暂停回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}

	if run.Verdict.Escalate {
		// 升级：翻车道 + 退回 open，让 LLM worker 在下一次取意图时接手这条意图；
		// 剧本已写回的事实/资产全部保留，成为 AI 那一轮的起点上下文。
		e.escalateIntent(t, intent.ID, run)
		e.touch(t.ID)
		t.NotifyDone(intent.ID) // 复用操作员补丁的唤醒路径：图变了 → 叫醒规划者
		return true
	}

	state := "done"
	if run.Reason == "max_turns" || run.Result == nil || run.Result.Exhausted {
		state = "exhausted" // 跑过但没探到东西：和 LLM worker 撞预算一样标 exhausted
	}
	if err := transitionIntentState(t.Store, intent.ID, "running", state); err != nil {
		log.Printf("[rule %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, err)
	}
	log.Printf("[rule %s] task %s 意图 #%d 确定性收口: %s (剧本 %s, 写回 %s, 0 token)",
		name, t.ID, intent.ID, state, run.Playbook, run.Writes)
	e.touch(t.ID)
	t.NotifyDone(intent.ID)
	return true
}

// escalateIntent 把一条确定性意图翻到 AI 车道并退回 open。
func (e *Engine) escalateIntent(t *Task, intentID int64, run agent.RuleRun) {
	if err := t.Store.EscalateIntentToAI(intentID); err != nil {
		log.Printf("[hybrid] task %s 意图 #%d 升级车道失败: %v", t.ID, intentID, err)
	}
	if err := transitionIntentState(t.Store, intentID, "running", "open"); err != nil {
		log.Printf("[hybrid] task %s 意图 #%d 升级后回退 open 失败: %v", t.ID, intentID, err)
	}
	log.Printf("[hybrid] task %s 意图 #%d 升级到 AI 车道(规则 %s): %s", t.ID, intentID, run.Verdict.RuleID, run.Verdict.Reason)
}

// demoteToAI 在确定性车道无法执行时把意图交回 AI 车道(退回 open)。
func (e *Engine) demoteToAI(t *Task, intentID int64, why string) {
	if err := t.Store.EscalateIntentToAI(intentID); err != nil {
		log.Printf("[hybrid] task %s 意图 #%d 回退 AI 车道失败: %v", t.ID, intentID, err)
	}
	if err := transitionIntentState(t.Store, intentID, "running", "open"); err != nil {
		log.Printf("[hybrid] task %s 意图 #%d 回退 open 失败: %v", t.ID, intentID, err)
	}
	log.Printf("[hybrid] task %s 意图 #%d 交回 AI 车道: %s", t.ID, intentID, why)
}
