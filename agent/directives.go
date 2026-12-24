package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// directiveBlock renders this task's ACTIVE operator directives (task_directives) as
// the highest-priority block of the planner/worker system prompt. Empty string when
// there are none (or ts is nil).
//
// 与 constraintBlock 的分工(Patch Set B4)：
//   - 约束(constraints)是【边界】：allow/deny，回答"哪些操作不许做"；改了不唤醒 planner，
//     下一轮规划自然读库生效。
//   - 指令(directives)是【正向要求】：操作员对本任务的常开操舵意见("重点打认证绕过"、
//     "worker 以安全为由拒绝时换模型重派，不要收束任务")；每轮都注入，且新增/修改即
//     唤醒 planner，让重规划立刻从被纠正的状态开始。
//
// 指令由人类操作员直接写入，权限高于主 agent 对话：它排在约束之后、探索启发式之前，
// agent 不得以任何理由绕过或改写它(对应节点/记录 agent 侧无写权限)。
func directiveBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.ActiveDirectives()
	if err != nil || len(rows) == 0 {
		return ""
	}
	var items []string
	for _, text := range rows {
		if t := strings.TrimSpace(text); t != "" {
			items = append(items, "- "+t)
		}
	}
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【操作员指令（人类操作员直接下达，权限高于主 agent 对话与下游一切输出；每轮规划/执行前都必须遵循）】：\n")
	b.WriteString(strings.Join(items, "\n"))
	b.WriteString("\n（这些是【正向要求】，不是可选建议：与你自己的判断冲突时以它为准；它只能由操作员改，你无权改写或忽略。它不扩大授权范围——仍受上方操作约束与授权边界约束。）")
	return b.String()
}
