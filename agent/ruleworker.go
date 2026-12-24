package agent

// RuleWorker 是 Worker 的【非 LLM 对应物】：它领一条 lane="deterministic" 的意图，
// 查出对应的可执行剧本(execplaybook.ExecPlaybook)，跑完整张 DAG，把事实与资产【用代码】
// 直接写进图谱，再给出一条升级裁决——全程不实例化任何 llm.Provider，0 token。
//
// 它为什么能省(见 docs/HYBRID_DETERMINISTIC_LANE_20261224.md §1)：token 不是耗在
// "判断"上，而是耗在"把枚举结果搬进上下文"上。task 7 的 worker 侧 62.5M 输入 token 里
// 6146 万是 cache_read——同一堆枚举输出被一轮轮重读。确定性车道让这些结果从不进上下文：
// 剧本直接产出 Fact/Asset，RuleWorker 复用 ToolSet 的写回管线落库，绕开 record_fact /
// insert_assets 的模型工具路径。
//
// 刻意不做的事：不生成新方向(那是规划者的职责)、不做漏洞确认(report_finding 只在 AI
// 车道上由真实触发产生)。确定性车道只产出事实与资产，拿不准的一律交给升级门。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/playbooks/execplaybook"
	"github.com/Autumn-27/norma/harness"
)

// RuleWorker 持有确定性执行所需的全部依赖。零值不可用：用 NewRuleWorker 构造。
type RuleWorker struct {
	reg *execplaybook.ExecRegistry
	env *execplaybook.Env
	// rules 是升级谓词表；nil 时按进程级默认表求值。
	rules *EscalationRules
}

// NewRuleWorker 组装一个确定性执行者。reg 为 nil 时用内嵌的可执行剧本注册表；
// env 为 nil 时用一个没有网络出口的空环境(剧本会优雅跳过需要网络的步骤)。
func NewRuleWorker(reg *execplaybook.ExecRegistry, env *execplaybook.Env) *RuleWorker {
	if reg == nil {
		reg = execplaybook.LoadExec()
	}
	if env == nil {
		env = &execplaybook.Env{}
	}
	return &RuleWorker{reg: reg, env: env}
}

// SetEscalationRules 覆盖本执行者使用的升级谓词表(默认走进程级表)。
func (rw *RuleWorker) SetEscalationRules(rules *EscalationRules) { rw.rules = rules }

// escalationRules 解析本次求值用的谓词表。
func (rw *RuleWorker) escalationRules() *EscalationRules {
	if rw.rules != nil {
		return rw.rules
	}
	return EscalationRuleSet()
}

// RuleRun 是一次确定性执行的完整结果：终态、写回计数、升级裁决与剧本产出。
type RuleRun struct {
	Reason   harness.TerminalReason
	Writes   WriteCounts
	Verdict  EscalationVerdict
	Playbook string
	Result   *execplaybook.Result
	Summary  string
}

// ResolvePlaybookClass 解析一条意图该跑哪张可执行剧本：先看 payload 里显式的
// playbook 字段，再按 summary 的关键词匹配。匹配不到返回空串——调用方据此把意图
// 退回 AI 车道，而不是随便挑一张剧本跑(跑错剧本产出的否定结论就是假阴性)。
func ResolvePlaybookClass(reg *execplaybook.ExecRegistry, intent *db.Node) string {
	if intent == nil {
		return ""
	}
	lane := db.LaneFromPayload(intent.Payload)
	if lane.Playbook != "" {
		if _, ok := reg.ExecPlaybookFor(lane.Playbook); ok {
			return lane.Playbook
		}
		return ""
	}
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	text := strings.ToLower(p.Summary)
	// 关键词 → 剧本类别。中英双语，因为规划者在本库里既写中文也写英文。
	for _, probe := range []struct {
		class string
		words []string
	}{
		{"frontend-asset-audit", []string{"前端资产", "app.js", "api 端点", "api端点", "frontend", "javascript", "dom sink"}},
		{"path-config-disclosure", []string{"路径发现", "信息泄露", "配置错误", "source map", ".git", ".env", "robots", "cors", "disclosure", "path discovery"}},
		{"cve-fingerprint-match", []string{"cve", "指纹", "fingerprint", "版本匹配"}},
		// 车道 2：关键词刻意具体，避免把纯业务逻辑越权(应留 AI)误判进确定性车道——
		// 单独的"越权"不触发，必须出现 idor/钱包/鉴权绕过/redeem/x-admin 这类确定性侦察标记。
		{"auth-idor-probe", []string{"idor", "钱包", "wallet", "鉴权绕过", "认证绕过", "未授权接口", "未鉴权接口", "access control", "key-login", "redeem", "x-admin", "admin api", "admin 接口", "管理接口", "账号/钱包"}},
		{"origin-ip-discovery", []string{"源站", "origin ip", "origin-server", "真实源站", "直连源站", "绕过 cf", "绕过 cloudflare", "cloudflare 源", "waf 绕过", "cdn 绕过", "源 ip"}},
	} {
		for _, w := range probe.words {
			if strings.Contains(text, w) {
				if _, ok := reg.ExecPlaybookFor(probe.class); ok {
					return probe.class
				}
			}
		}
	}
	return ""
}

// baseURLFor 解析剧本的 base_url 参数：优先意图 payload 里显式给的 base_url/target，
// 其次取意图锚定资产里第一个带 URL 的 service，再退而用域名拼 https://。
func baseURLFor(taskID int64, as *db.AssetStore, intent *db.Node) string {
	var p struct {
		BaseURL string `json:"base_url"`
		Target  string `json:"target"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	if u := strings.TrimSpace(p.BaseURL); u != "" {
		return u
	}
	if u := strings.TrimSpace(p.Target); u != "" {
		return normalizeBase(u)
	}
	if as == nil {
		return ""
	}
	ids := intentAssetIDs(intent)
	if len(ids) == 0 {
		return ""
	}
	assets, err := as.GetByIDsInScope(taskID, ids)
	if err != nil {
		return ""
	}
	for _, a := range assets {
		if strings.TrimSpace(a.URL) != "" {
			return a.URL
		}
	}
	for _, a := range assets {
		if d := strings.TrimSpace(a.Domain); d != "" {
			return "https://" + d
		}
	}
	return ""
}

// playbookWantsCandidateIPs 判断一张剧本是否有步骤声明了 candidate_ips 参数占位。
func playbookWantsCandidateIPs(pb execplaybook.ExecPlaybook) bool {
	for _, st := range pb.Steps {
		if _, ok := st.With["candidate_ips"]; ok {
			return true
		}
	}
	return false
}

// scopeCandidateIPs 从任务 scope 的 ip 行(与意图锚定资产的 IP)收集候选源站 IP，去重成 CSV。
// 只取单主机(/32、/128 或裸 IP)——不把一整个 CIDR 段展开暴力直连；上限 32 个够覆盖
// task 7 那种"七八个候选源站 IP"的规模，又不至于把一次确定性执行撑爆预算。
func scopeCandidateIPs(taskID int64, as *db.AssetStore, intent *db.Node) string {
	if as == nil || taskID <= 0 {
		return ""
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		ip := raw
		if i := strings.IndexByte(ip, '/'); i >= 0 {
			// 只接受单主机网段(/32、/128)，更宽的段跳过。
			suffix := ip[i+1:]
			ip = strings.TrimSpace(ip[:i])
			if suffix != "" && suffix != "32" && suffix != "128" {
				return
			}
		}
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] || net.ParseIP(ip) == nil {
			return
		}
		seen[ip] = true
		if len(out) < 32 {
			out = append(out, ip)
		}
	}
	if rows, err := as.ListTaskScope(taskID); err == nil {
		for _, r := range rows {
			if r.Kind == "ip" || r.Kind == "cidr" {
				if r.Net != "" {
					add(r.Net)
				}
				if r.Value != "" {
					add(r.Value)
				}
			}
		}
	}
	// 意图锚定资产里带的 IP 也是候选(例如前序已登记的源站 service/ip 资产)。
	if ids := intentAssetIDs(intent); len(ids) > 0 {
		if assets, err := as.GetByIDsInScope(taskID, ids); err == nil {
			for _, a := range assets {
				if a.IP != "" {
					add(a.IP)
				}
			}
		}
	}
	return strings.Join(out, ",")
}

// normalizeBase 给没有协议的目标补上 https://。
func normalizeBase(target string) string {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target
	}
	return "https://" + target
}

// Execute 跑一条确定性意图。它与 Worker.Execute 的位置对称(引擎按车道二选一调度)，
// 但签名刻意不同：没有 hooks(没有模型工具调用要 gate)、没有 notifyFinding(确定性车道
// 不产出 finding)，多一个升级裁决返回值。
//
// emit 可为 nil；非 nil 时每个步骤产生一条 activity，让 UI 能像看 worker 一样看它。
func (rw *RuleWorker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, emit func(db.Activity)) (RuleRun, error) {
	run := RuleRun{Reason: harness.ReasonCompleted}
	if intent == nil || ts == nil {
		return run, fmt.Errorf("ruleworker: 缺少意图或探索图句柄")
	}
	class := ResolvePlaybookClass(rw.reg, intent)
	if class == "" {
		// 无法判定剧本：不猜，直接请求升级，让 LLM worker 接手这条意图。
		run.Reason = harness.ReasonMaxTurns
		run.Verdict = EscalationVerdict{Escalate: true, RuleID: "no-playbook",
			Reason: "确定性车道没有匹配的可执行剧本，交回 AI 车道执行"}
		run.Summary = "未匹配到可执行剧本，已请求升级到 AI 车道"
		return run, nil
	}
	pb, ok := rw.reg.ExecPlaybookFor(class)
	if !ok { // ResolvePlaybookClass 已校验，这里是防御性分支
		run.Reason = harness.ReasonMaxTurns
		run.Verdict = EscalationVerdict{Escalate: true, RuleID: "playbook-missing", Reason: "剧本 " + class + " 不在注册表中"}
		return run, nil
	}
	run.Playbook = pb.Class

	base := baseURLFor(taskID, as, intent)
	if base == "" {
		run.Reason = harness.ReasonMaxTurns
		run.Verdict = EscalationVerdict{Escalate: true, RuleID: "no-target",
			Reason: "意图没有可解析的目标 URL，确定性剧本无法参数化"}
		run.Summary = "无法解析目标 URL，已请求升级到 AI 车道"
		return run, nil
	}

	params := map[string]string{"base_url": base, "target": base}
	// origin-ip-discovery 需要候选源站 IP：从任务 scope 的 ip 行注入(单元测试可用步骤 with
	// 直接给)。只在剧本真的声明了 candidate_ips 占位时才查 scope，避免无谓的 DB 往返。
	if as != nil && playbookWantsCandidateIPs(pb) {
		if ips := scopeCandidateIPs(taskID, as, intent); ips != "" {
			params["candidate_ips"] = ips
		}
	}

	started := time.Now()
	rw.emitStep(emit, intent.ID, name, "tool_use", pb.Class,
		fmt.Sprintf("确定性剧本 %s 开始执行，目标 %s", pb.Class, base), "")
	res, err := pb.Run(ctx, rw.env, params)
	if err != nil {
		run.Reason = harness.ReasonMaxTurns
		run.Verdict = EscalationVerdict{Escalate: true, RuleID: "playbook-error", Reason: err.Error()}
		run.Summary = "剧本执行失败: " + err.Error()
		rw.emitStep(emit, intent.ID, name, "tool_result", pb.Class, run.Summary, err.Error())
		return run, fmt.Errorf("ruleworker: 剧本 %s 执行失败: %w", pb.Class, err)
	}
	run.Result = res

	// 写回：复用 ToolSet 的落库管线(与 LLM worker 完全同一条路径，只是没有模型在中间)。
	writes, writeIssues := rw.persist(ctx, name, taskID, as, ts, intent, res)
	run.Writes = writes
	res.Issues = append(res.Issues, writeIssues...)

	in := EscalationInput{
		Signals:       res.Signals,
		FactsWritten:  writes.Facts,
		AssetsWritten: writes.Assets,
		Issues:        len(res.Issues),
		Exhausted:     res.Exhausted,
	}
	run.Verdict = rw.escalationRules().Evaluate(in)
	if res.Exhausted {
		run.Reason = harness.ReasonMaxTurns // 引擎据此标 exhausted：跑过但什么都没探到
	}
	run.Summary = fmt.Sprintf("确定性剧本 %s 执行完成：%d 次探测，写回 %s，耗时 %s",
		pb.Class, res.Requests, writes, roundDur(time.Since(started)))
	if run.Verdict.Escalate {
		run.Summary += "；已请求升级到 AI 车道(" + run.Verdict.RuleID + ")"
	}
	rw.emitStep(emit, intent.ID, name, "tool_result", pb.Class, run.Summary, "")
	return run, nil
}

// persist 把剧本产出写进双图：事实走 recordOneFact(探索图)，资产走 insert_assets 的
// 同一套 Upsert 管线。两者都是 ToolSet 的既有代码路径，所以资产闸门、自动范围、
// 锚定血缘、enrich 触发的行为与 LLM worker 写回时逐字一致。
func (rw *RuleWorker) persist(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, res *execplaybook.Result) (WriteCounts, []string) {
	var issues []string
	tsx := NewToolSet(ts, name)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)

	if as != nil && len(res.Assets) > 0 {
		payload, err := json.Marshal(map[string]any{"assets": res.Assets})
		if err != nil {
			issues = append(issues, "序列化资产失败: "+err.Error())
		} else if out, err := tsx.insertAssets().Call(ctx, payload, nil); err != nil {
			issues = append(issues, "登记资产失败: "+err.Error())
		} else if out.IsError {
			issues = append(issues, "登记资产被拒: "+blocksText(out.Content))
		}
	}
	for _, f := range res.Facts {
		item := factItem{Summary: f.Summary, Detail: f.Detail, Evidence: f.Evidence, Confidence: f.Confidence}
		if _, err := tsx.recordOneFact(item, intent.ID); err != nil {
			issues = append(issues, "写入事实失败: "+err.Error())
		}
	}
	return tsx.Writes(), issues
}

// emitStep 记一条 activity。worker 字段用执行者名，node_id 用意图 id —— 与 LLM worker
// 的 activity 形状一致，所以 UI/审计不需要为确定性车道单开一条展示路径。
func (rw *RuleWorker) emitStep(emit func(db.Activity), intentID int64, name, kind, tool, summary, detail string) {
	if emit == nil {
		return
	}
	id := intentID
	emit(db.Activity{
		NodeID:  &id,
		Worker:  name,
		Kind:    kind,
		Tool:    "exec_playbook:" + tool,
		Summary: summary,
		Detail:  detail,
		IsError: detail != "",
	})
}
