package agent

// 模板规划者(template planner)：任务启动时【不调用 LLM 规划者】，直接把一组固定的
// 确定性侦察意图展开进探索图。origin="planner"、lane="deterministic"，worker 池里的
// 确定性执行者会像领普通意图一样领走它们。
//
// 为什么(见 docs/HYBRID_DETERMINISTIC_LANE_20261224.md §6)：task 7 的首轮规划同样要
// 烧 planner 的上下文，才能产出"抓前端资产"、"查路径泄露"、"匹配 CVE"这三条谁都知道
// 该做的侦察意图。既然它们固定、确定性、且必做，就不该用 token 去"想"出来。
// AI 规划者的第一轮推迟到这些意图跑完(或升级门触发)之后，那时它读到的是已经填好的
// 事实，而不是一张空图。
//
// 默认关闭：只有引擎侧显式接线(Engine.SetHybridSeed)的任务才会播种，所以既有任务的
// 行为逐字不变。

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/playbooks/execplaybook"
)

// SeedPlaybookClasses 是模板规划者默认播种的剧本类别，顺序即优先级(先侦察面、
// 再泄露面、最后指纹/CVE——后者依赖前两者补齐的资产)。
var SeedPlaybookClasses = []string{
	"frontend-asset-audit",
	"path-config-disclosure",
	"cve-fingerprint-match",
	// 车道 2：认证面/IDOR 与源站暴露同样是"谁都知道该做、且确定性"的侦察，排在侦察面与
	// 泄露面之后(它们复用前两者补齐的端点与前置信息)。播种仍受引擎侧 opt-in 门控，
	// 默认关闭，所以加进来不改变既有任务的默认行为。
	"auth-idor-probe",
	"origin-ip-discovery",
}

// SeedIntent 描述一条待播种的确定性意图。
type SeedIntent struct {
	Class       string
	Summary     string
	Priority    int
	TokenBudget int
	AssetIDs    []int64
	BaseURL     string
}

// SeedTemplateIntents 把 classes 指定的剧本展开成确定性意图写进图。
// 返回新建的意图 id(与 classes 同序，跳过的类别不占位)。
//
// 幂等性：同一剧本类别在本探索里已经有未删除的意图时跳过，所以重启自动恢复或重复
// 调用不会把图撑成三份。anchors 用传入的资产 id，让意图在 UI 上挂到目标资产下。
func SeedTemplateIntents(ts *db.ExplorationStore, reg *execplaybook.ExecRegistry, baseURL string, assetIDs []int64, classes []string, budget int) ([]int64, error) {
	if ts == nil {
		return nil, fmt.Errorf("模板规划者: 缺少探索图句柄")
	}
	if reg == nil {
		reg = execplaybook.LoadExec()
	}
	if strings.TrimSpace(baseURL) == "" {
		return nil, fmt.Errorf("模板规划者: 缺少目标 URL，无法参数化确定性剧本")
	}
	if len(classes) == 0 {
		classes = SeedPlaybookClasses
	}
	existing, err := seededClasses(ts)
	if err != nil {
		return nil, err
	}
	var ids []int64
	priority := 8 // 与规划者给侦察类意图的常用优先级一致
	for _, class := range classes {
		pb, ok := reg.ExecPlaybookFor(class)
		if !ok {
			continue // 注册表里没有的类别直接跳过：绝不播一条跑不起来的意图
		}
		if existing[class] {
			continue
		}
		payload := map[string]any{
			"summary":  fmt.Sprintf("[确定性侦察] %s：%s（目标 %s）", pb.Title, pb.Summary, baseURL),
			"base_url": baseURL,
		}
		if len(assetIDs) > 0 {
			payload["asset_ids"] = assetIDs
		}
		id, err := ts.AddLaneIntent(payload, priority, assetIDs, "planner", db.LaneDeterministic, budget, class)
		if err != nil {
			return ids, fmt.Errorf("模板规划者: 播种剧本 %s 失败: %w", class, err)
		}
		ids = append(ids, id)
		priority-- // 后续剧本略低一档，保持声明顺序即执行顺序
	}
	return ids, nil
}

// seededClasses 读出本探索里已经存在的确定性剧本类别(任何非 deleted 状态都算)，
// 用于播种去重。
func seededClasses(ts *db.ExplorationStore) (map[string]bool, error) {
	out := map[string]bool{}
	nodes, err := ts.ListByKind(db.KindIntent, 500)
	if err != nil {
		return out, fmt.Errorf("模板规划者: 读取既有意图失败: %w", err)
	}
	for _, node := range nodes {
		if node == nil || node.State == db.StateIntentDeleted {
			continue
		}
		lane := db.LaneFromPayload(node.Payload)
		if lane.Lane == db.LaneDeterministic && lane.Playbook != "" {
			out[lane.Playbook] = true
		}
	}
	return out, nil
}
