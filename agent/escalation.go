package agent

// 升级门(escalation gate)：一条确定性意图跑完可执行剧本后，决定它是就地以 0 token
// 收口，还是翻到 AI 车道叫醒规划者/LLM worker。
//
// 设计要点(见 docs/HYBRID_DETERMINISTIC_LANE_20261224.md §4)：
//  1. 判据是【声明式】的——一张 {field, op, value} 的谓词表，默认内嵌在
//     playbooks/execplaybook/escalation.json，运行期可用 ARTEX_ESCALATION_RULES 指向外部文件覆盖。
//     加一条新判据不需要改 Go 代码。
//  2. 求值顺序即优先级，第一条命中的规则给出裁决；全不命中 = 不升级。
//  3. 宁可多升级一次，也不要把一个需要判断的点静默收口——token 省在枚举上，不省在判断上。
//     task 7 里真正该留给 AI 的三个点(muse admin-secret 成链、假阳性裁定、Nezha 面板解读)
//     分别对应 secrets_found / conflicting_tools / unknown_banner 三条规则。

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/playbooks/execplaybook"
)

// EscalationEnvVar 指向一个覆盖默认谓词表的 JSON 文件。解析失败时回落内嵌默认表，
// 并把原因记在 Issues 里——一张写坏的规则文件不该让确定性车道整体失灵。
const EscalationEnvVar = "ARTEX_ESCALATION_RULES"

// 合法比较操作符。
const (
	OpIsTrue  = "is_true"
	OpIsFalse = "is_false"
	OpGTE     = "gte"
	OpLTE     = "lte"
	OpEQ      = "eq"
)

// EscalationCondition 是一条谓词：对 EscalationInput 摊平后的某个字段做一次比较。
type EscalationCondition struct {
	Field string   `json:"field"`
	Op    string   `json:"op"`
	Value *float64 `json:"value,omitempty"`
}

// EscalationRule 是一条规则：全部条件成立(AND)时给出 Verdict。
type EscalationRule struct {
	ID      string                `json:"id"`
	When    []EscalationCondition `json:"when"`
	Verdict string                `json:"verdict"` // escalate | close
	Reason  string                `json:"reason"`
}

// EscalationRules 是整张谓词表。
type EscalationRules struct {
	FormatVersion  int    `json:"format_version"`
	Note           string `json:"note"`
	ConfidenceBand struct {
		Low  float64 `json:"low"`
		High float64 `json:"high"`
	} `json:"confidence_band"`
	Rules  []EscalationRule `json:"rules"`
	Issues []string         `json:"-"`
}

// EscalationInput 是一次确定性执行的全部可判字段：剧本信号 + 写回计数。
type EscalationInput struct {
	Signals       execplaybook.Signals
	FactsWritten  int
	AssetsWritten int
	Issues        int
	Exhausted     bool
}

// Map 摊平成谓词表按名字取值的形式。字段名即 escalation.json 里的 field。
func (in EscalationInput) Map() map[string]any {
	m := in.Signals.Map()
	m["facts_written"] = in.FactsWritten
	m["assets_written"] = in.AssetsWritten
	m["issues"] = in.Issues
	m["exhausted"] = in.Exhausted
	return m
}

// EscalationVerdict 是裁决结果。Escalate=false 时意图在确定性车道就地收口。
type EscalationVerdict struct {
	Escalate bool   `json:"escalate"`
	RuleID   string `json:"rule_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

var (
	escalationMu  sync.RWMutex
	escalationSet *EscalationRules
)

// EscalationRuleSet 返回进程级的谓词表(首次调用时加载，之后复用)。
func EscalationRuleSet() *EscalationRules {
	escalationMu.RLock()
	set := escalationSet
	escalationMu.RUnlock()
	if set != nil {
		return set
	}
	return ReloadEscalationRules(os.Getenv(EscalationEnvVar))
}

// ReloadEscalationRules 按给定路径重载谓词表(path 为空 = 用内嵌默认表)，并把它设为
// 进程级当前表。供运维热更与测试使用。
func ReloadEscalationRules(path string) *EscalationRules {
	set := loadEscalationRules(path)
	escalationMu.Lock()
	escalationSet = set
	escalationMu.Unlock()
	return set
}

func loadEscalationRules(path string) *EscalationRules {
	var issues []string
	raw := execplaybook.DefaultEscalationRules()
	if p := strings.TrimSpace(path); p != "" {
		if b, err := os.ReadFile(p); err != nil {
			issues = append(issues, fmt.Sprintf("读取升级判据文件 %s 失败，回落内嵌默认表: %v", p, err))
		} else {
			raw = b
		}
	}
	set, err := ParseEscalationRules(raw)
	if err != nil {
		issues = append(issues, "解析升级判据失败，回落内嵌默认表: "+err.Error())
		set, err = ParseEscalationRules(execplaybook.DefaultEscalationRules())
		if err != nil { // 内嵌表损坏属于构建期缺陷：退化为"永不升级"而不是崩溃
			set = &EscalationRules{}
			issues = append(issues, "内嵌升级判据损坏: "+err.Error())
		}
	}
	set.Issues = append(set.Issues, issues...)
	return set
}

// ParseEscalationRules 解析一张谓词表，并剔除写坏的规则(未知操作符/缺字段/缺阈值)。
func ParseEscalationRules(data []byte) (*EscalationRules, error) {
	var set EscalationRules
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("escalation: 解析谓词表失败: %w", err)
	}
	if set.FormatVersion != 1 {
		return nil, fmt.Errorf("escalation: unsupported format_version %d", set.FormatVersion)
	}
	kept := set.Rules[:0]
	for _, rule := range set.Rules {
		if strings.TrimSpace(rule.ID) == "" || len(rule.When) == 0 {
			set.Issues = append(set.Issues, "跳过一条缺 id 或缺条件的规则")
			continue
		}
		bad := ""
		for _, cond := range rule.When {
			if strings.TrimSpace(cond.Field) == "" {
				bad = "条件缺 field"
				break
			}
			switch cond.Op {
			case OpIsTrue, OpIsFalse:
			case OpGTE, OpLTE, OpEQ:
				if cond.Value == nil {
					bad = "操作符 " + cond.Op + " 缺 value"
				}
			default:
				bad = "未知操作符 " + cond.Op
			}
			if bad != "" {
				break
			}
		}
		if bad != "" {
			set.Issues = append(set.Issues, rule.ID+": "+bad+"，已跳过")
			continue
		}
		if rule.Verdict == "" {
			rule.Verdict = "escalate"
		}
		kept = append(kept, rule)
	}
	set.Rules = kept
	return &set, nil
}

// Evaluate 按序求值，返回第一条命中的规则的裁决。全不命中 = 不升级(0 token 收口)。
func (r *EscalationRules) Evaluate(in EscalationInput) EscalationVerdict {
	if r == nil {
		return EscalationVerdict{}
	}
	values := in.Map()
	for _, rule := range r.Rules {
		if !matchAll(rule.When, values) {
			continue
		}
		if rule.Verdict == "close" {
			return EscalationVerdict{Escalate: false, RuleID: rule.ID, Reason: rule.Reason}
		}
		return EscalationVerdict{Escalate: true, RuleID: rule.ID, Reason: rule.Reason}
	}
	return EscalationVerdict{}
}

func matchAll(conds []EscalationCondition, values map[string]any) bool {
	for _, cond := range conds {
		raw, ok := values[cond.Field]
		if !ok {
			return false // 未知字段永不命中：写错字段名不该变成"永远升级"
		}
		if !matchOne(cond, raw) {
			return false
		}
	}
	return true
}

func matchOne(cond EscalationCondition, raw any) bool {
	switch cond.Op {
	case OpIsTrue:
		b, ok := raw.(bool)
		return ok && b
	case OpIsFalse:
		b, ok := raw.(bool)
		return ok && !b
	}
	num, ok := toFloat(raw)
	if !ok || cond.Value == nil {
		return false
	}
	switch cond.Op {
	case OpGTE:
		return num >= *cond.Value
	case OpLTE:
		return num <= *cond.Value
	case OpEQ:
		return num == *cond.Value
	}
	return false
}

func toFloat(raw any) (float64, bool) {
	switch v := raw.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}
