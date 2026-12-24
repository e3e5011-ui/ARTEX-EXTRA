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
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/playbooks/execplaybook"
)

// HybridWebAsset 是播种派生要用到的一条 web 资产的最小视图：它的 id 与 http(s) URL。
type HybridWebAsset struct {
	ID  int64
	URL string
}

// HybridSeedMarker 是逐任务 opt-in 混合播种的备注标记。任务 Remark 里含它即视为已选入。
const HybridSeedMarker = "[hybrid-seed]"

// HybridSeedEnvVar 是进程级 opt-in 开关(= "1" 时所有任务默认启用模板播种)。默认不设 =
// 全局关闭，只有带 HybridSeedMarker 的任务才播种。
const HybridSeedEnvVar = "ARTEX_HYBRID_SEED"

// hybridSeedOptIn 判断一个任务是否选入了模板播种。两条等价开关(满足其一即选入)：
//  1. 进程级：环境变量 ARTEX_HYBRID_SEED=1 —— 给整机/整环境打开(便于灰度与压测)。
//  2. 逐任务：任务 Remark 含标记 "[hybrid-seed]" —— 只给个别任务打开。
//
// 两者默认都不成立，所以 DefaultHybridSeed 对既有任务一律返回 ok=false，调度路径逐字不变。
func hybridSeedOptIn(t *Task) bool {
	if t == nil {
		return false
	}
	if strings.TrimSpace(os.Getenv(HybridSeedEnvVar)) == "1" {
		return true
	}
	return strings.Contains(t.Remark, HybridSeedMarker)
}

// DefaultHybridSeed 是接到 SetHybridSeed 的默认实现：为选入的任务派生要播种的目标 URL
// 与根 web 资产 id。未选入(见 hybridSeedOptIn)时返回 ok=false —— 不播种，行为与本补丁
// 之前完全一致。选入后从任务的 scope root_domain / http(s) 资产里派生，绝不自造协议：
// 优先用资产已有的 http(s) URL，没有 web 资产时才退用 scope 根域按 https 约定(与
// agent.baseURLFor/normalizeBase 同一约定)兜底。
func (e *Engine) DefaultHybridSeed(t *Task) (string, []int64, bool) {
	if !hybridSeedOptIn(t) {
		return "", nil, false // inert：未选入 = 不播种
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return "", nil, false
	}
	if e.seedTarget == nil {
		return "", nil, false
	}
	roots, assets := e.seedTarget(taskID)
	return deriveHybridSeedTarget(roots, assets)
}

// deriveHybridSeedTarget 是 DefaultHybridSeed 的纯函数核心(无 DB，便于单测)：
// baseURL 取第一个带 http(s) 协议的 web 资产 URL；assetIDs 取与该 URL 同主机的全部 web
// 资产(即"根 web 资产")。没有 web 资产时，用第一个 scope 根域按 https 兜底，assetIDs 为空。
// 无法派生出任何目标则返回 ok=false(不播种)。
func deriveHybridSeedTarget(roots []string, assets []HybridWebAsset) (string, []int64, bool) {
	base := ""
	for _, a := range assets {
		if hasHTTPScheme(a.URL) {
			base = a.URL
			break
		}
	}
	var ids []int64
	if base != "" {
		baseHost := hostOf(base)
		for _, a := range assets {
			if hasHTTPScheme(a.URL) && hostOf(a.URL) == baseHost && a.ID > 0 {
				ids = append(ids, a.ID)
			}
		}
	} else {
		for _, r := range roots {
			if d := strings.TrimSpace(r); d != "" {
				base = "https://" + d // 与 agent.normalizeBase 同一 https 约定，而非自造任意协议
				break
			}
		}
	}
	if base == "" {
		return "", nil, false
	}
	return base, ids, true
}

// readSeedTargetFromAssets 是生产用的播种源：从 Manager 资产库读任务的 scope 根域与
// http(s) service 资产。Manager/资产库缺席时返回空，DefaultHybridSeed 据此不播种。
func (e *Engine) readSeedTargetFromAssets(taskID int64) ([]string, []HybridWebAsset) {
	if e.m == nil || e.m.assets == nil {
		return nil, nil
	}
	var roots []string
	if rows, err := e.m.assets.ListTaskScope(taskID); err == nil {
		for _, r := range rows {
			if (r.Kind == "root_domain" || r.Kind == "subdomain") && strings.TrimSpace(r.Domain) != "" {
				roots = append(roots, r.Domain)
			}
		}
	}
	var assets []HybridWebAsset
	if svcs, err := e.m.assets.QueryByTask(taskID, "service", 50, 0); err == nil {
		for _, a := range svcs {
			if hasHTTPScheme(a.URL) {
				assets = append(assets, HybridWebAsset{ID: a.ID, URL: a.URL})
			}
		}
	}
	return roots, assets
}

func hasHTTPScheme(u string) bool {
	u = strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return ""
}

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
