package execplaybook

import _ "embed"

// escalation.json 与可执行剧本注册表 exec_registry.json 同目录(playbooks/ 树下，紧挨着
// 文档剧本的 registry.json)：确定性车道的升级判据就放在剧本旁边，
// 因为"什么时候该叫醒 AI"和"剧本都查了什么"是同一件事的两面。内嵌一份作为默认值，
// 运行期可用 ARTEX_ESCALATION_RULES 指向外部文件覆盖(见 agent/escalation.go)。
//
//go:embed escalation.json
var embeddedEscalationRules []byte

// DefaultEscalationRules 返回内嵌的升级谓词表原文(JSON)。调用方自己解析，
// 所以 playbooks 不必知道 agent 侧的裁决类型。
func DefaultEscalationRules() []byte {
	out := make([]byte, len(embeddedEscalationRules))
	copy(out, embeddedEscalationRules)
	return out
}
