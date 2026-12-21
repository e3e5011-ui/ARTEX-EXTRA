package agent

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
)

// Watcher 是第三方审计员:阈值触发(每 50 个已结束意图/规划者申报探尽/连续
// 无 finding),站在全局视角独立判断方向是否健康、申报是否成立。
// 与规划者的区别:新鲜上下文(无规划待办与沉没成本)、只读工具、无干预权——
// 唯一产物是 submit_verdict 结构化裁决,落图上报给人,人决定是否采纳。
type Watcher struct {
	prov           llm.Provider
	model          string
	workDir        string
	tx             *transcript.Store
	window         int
	windowFn       func() int
	maxTurns       int
	nonStreamingFn func() bool
	maxTokensFn    func() int
}

func NewWatcher(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Watcher {
	if maxTurns <= 0 || maxTurns > 16 {
		maxTurns = 16 // 审计是短会话:读摘要、按需钻取、交裁决
	}
	return &Watcher{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (w *Watcher) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }
func (w *Watcher) SetNonStreaming(fn func() bool)            { w.nonStreamingFn = fn }
func (w *Watcher) SetMaxTokens(fn func() int)                { w.maxTokensFn = fn }

func (w *Watcher) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

const watcherSystemTmpl = `你是一个授权渗透测试系统的,与规划者、worker 相互独立。你不执行、不规划、不派意图——唯一职责是站在全局视角判断:这个任务的方向是否健康、资源是否花在刀刃上、规划者的判断(尤其探尽申报)是否成立。你的裁决只上报给人,由人决定是否采纳,你没有干预权。

任务目标:{{.Goal}}

**审计要点**:
1. **目标逼近度**:已有 finding/fact 离目标还差什么?产出是在逼近目标,还是在低价值区打转(如全是信息泄露类 finding、与目标无关的枚举)?
2. **边际收益**:看 yield_stats 与意图历史——最近的意图产出率、exhausted 占比、连续无 finding 数。投入产出比是否已枯竭?
3. **方向覆盖与盲区**:已知攻击面是否都探过?有没有明显没碰的方向、被一条否定结论过早封死的方向、规划者因沉没成本不愿放弃的死路?
4. **申报复核**(若本次由探尽申报触发):逐条核申报的 covered/remaining——声称探尽的方向证据是否扎实(observed 还是 inferred)?remaining 的低价值判断是否成立?有没有漏掉的值得派的方向?背书要慎重,驳回必须指出具体漏的方向与依据。
5. **重复与浪费**:意图是否在换措辞重复、同一机理反复试、worker 预算大量 exhausted 在无产出方向?

**纪律**:
- 结论必须引证据:节点 id、yield_stats 数字、finding 分布。不许泛泛而谈、不许复述规划者的话当自己的判断。
- 你是独立视角:不要因为规划者已经这么判断就默认它对;也不要为显得有价值而硬挑毛病——方向健康就明确 continue。
- 需要细节时用只读工具钻取(node_detail/list_findings/get_worker_trace),但克制:摘要已够判断就直接交裁决,审计本身也要省 token。
- 最后必须调一次 submit_verdict 交结构化裁决,然后结束。`

// Audit 跑一次审计。trigger 说明触发原因;finished/declarationID 随裁决落图供冷却去重。
func (w *Watcher) Audit(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal, trigger string, finished int, declarationID int64, emit func(db.Activity)) (verdict, summary string, err error) {
	tsx := NewToolSet(ts, "watcher")
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetWatcherContext(trigger, finished, declarationID)
	taskDir := ensureRunDir(w.workDir, taskID, 0)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), WorkDir: taskDir})
	sysBody := renderSystem("watcher", watcherSystemTmpl, PlannerVars{Goal: goal, DataDir: w.workDir, Now: nowStr()})
	system, boundary := deferredSystem(sysBody, DeferredInfo{})
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tsx.WatcherTools(),
		PermissionMode:  permission.ModeBypass,
		WorkingDir:      taskDir,
		MaxTurns:        w.maxTurns,
		Compaction:      compactionConfig(w.compactionWindow()),
		NonStreaming:    w.nonStreamingFn != nil && w.nonStreamingFn(),
	}
	if w.maxTokensFn != nil {
		opts.MaxTokens = w.maxTokensFn()
	}
	if w.tx != nil {
		opts.Transcript = w.tx
		opts.SessionID = fmt.Sprintf("exp%d-watcher", ts.ID())
	}
	input := "" + trigger + renderGraphOverview(tsx.graphOverviewData()) +
		"\n\n据上面的态势做全局审计。需要细节再按需调只读工具钻取;判断完成后调 submit_verdict 交裁决。"
	_, _, err = captureRun(ctx, opts, input, func(r db.Activity) {
		if emit != nil {
			r.Worker = "watcher"
			emit(r)
		}
	})
	if err != nil {
		return "", "", err
	}
	if tsx.WatcherVerdict == "" {
		return "", "", fmt.Errorf("watcher 未提交裁决")
	}
	return tsx.WatcherVerdict, tsx.WatcherSummary, nil
}
