package db

// 规划者「探尽申报」(declare_exhausted):目标未达成、但已无值得派 worker 的方向时
// 的合法出口。申报落为一条 hint 节点(payload.type='planner_exhausted'),引擎据此
// 跳过后续规划轮(心跳不再烧 token),直到人给出新输入(新 hint/goal/intent 节点
// 出现在申报之后)自动解除。没有这个出口时,「frontier 空必须产出意图」的硬底线
// 会逼规划者把已探方向换措辞重派、派低价值复核来凑数。

const PlannerExhaustedType = "planner_exhausted"

// DeclarePlannerExhausted 记录一次探尽申报,返回节点 id。
func (s *ExplorationStore) DeclarePlannerExhausted(covered, remaining, needs string) (int64, error) {
	return s.AddNode(KindHint, map[string]any{
		"type":      PlannerExhaustedType,
		"text":      "规划者探尽申报:已无值得派 worker 的方向,等待人的新输入(新提示/新目标/直投意图)或调整目标。",
		"covered":   covered,
		"remaining": remaining,
		"needs":     needs,
	}, 0, "active", "planner", nil)
}

// PlannerExhausted 返回当前生效的探尽申报节点(无则 nil,false)。
// 申报之后出现任何新的 hint/goal/intent 节点(人的新输入,或规划者自己又派了
// 意图)即视为已解除——解除不靠显式撤销,靠图本身的新变动。
func (s *ExplorationStore) PlannerExhausted() (*Node, bool, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='hint' AND state='active'
  AND payload->>'type'=$2
ORDER BY id DESC LIMIT 1`, s.expID, PlannerExhaustedType)
	if err != nil {
		return nil, false, err
	}
	nodes, err := scanNodes(rows)
	rows.Close()
	if err != nil || len(nodes) == 0 {
		return nil, false, err
	}
	decl := nodes[0]
	var superseded bool
	// watcher 裁决节点也是 hint,但它只是审计上报、不是人的新输入,不能解除申报。
	err = s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND id>$2 AND kind IN ('hint','goal','intent')
  AND COALESCE(payload->>'type','') NOT IN ('watcher_verdict','planner_exhausted'))`,
		s.expID, decl.ID).Scan(&superseded)
	if err != nil {
		return nil, false, err
	}
	if superseded {
		return nil, false, nil
	}
	return decl, true, nil
}

// IntentYieldStats 是边际收益闸门的输入:最近 window 个已结束意图的产出情况。
// consecutive_no_finding 从最近一个已结束意图往回数,连续多少个没有产出 finding;
// 规划者据此判断是否已进入边际收益递减区、应申报探尽而非继续派。
func (s *ExplorationStore) IntentYieldStats(window int) (map[string]any, error) {
	if window <= 0 {
		window = 20
	}
	rows, err := s.db.Query(`
SELECT n.id, n.state,
  EXISTS(SELECT 1 FROM exploration_edges e JOIN exploration_nodes c ON c.id=e.dst_id
         WHERE e.src_id=n.id AND e.rel='yields' AND c.kind='finding') AS yielded_finding,
  EXISTS(SELECT 1 FROM exploration_edges e JOIN exploration_nodes c ON c.id=e.dst_id
         WHERE e.src_id=n.id AND e.rel='yields' AND c.kind='fact') AS yielded_fact
FROM exploration_nodes n
WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state IN ('done','exhausted','blocked')
ORDER BY n.completed_at DESC NULLS LAST, n.id DESC
LIMIT $2`, s.expID, window)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var finished, done, exhausted, blocked, withFinding, withFact, zeroYield int
	consecutiveNoFinding := 0
	stillCounting := true
	for rows.Next() {
		var id int64
		var state string
		var yFinding, yFact bool
		if err := rows.Scan(&id, &state, &yFinding, &yFact); err != nil {
			return nil, err
		}
		finished++
		switch state {
		case "done":
			done++
		case "exhausted":
			exhausted++
		case "blocked":
			blocked++
		}
		if yFinding {
			withFinding++
			stillCounting = false
		} else if stillCounting {
			consecutiveNoFinding++
		}
		if yFact {
			withFact++
		}
		if !yFinding && !yFact {
			zeroYield++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return map[string]any{
		"window":                 window,
		"finished":               finished,
		"done":                   done,
		"exhausted":              exhausted,
		"blocked":                blocked,
		"with_finding":           withFinding,
		"with_fact":              withFact,
		"zero_yield":             zeroYield,
		"consecutive_no_finding": consecutiveNoFinding,
	}, nil
}

// WatcherVerdictType 是第三方审计(watcher)裁决节点的 payload.type。
const WatcherVerdictType = "watcher_verdict"

// LastWatcherVerdict 返回最近一次 watcher 裁决节点(无则 nil)。
// 触发逻辑据其 payload 里的 finished_at_audit / declaration_id 做冷却与去重。
func (s *ExplorationStore) LastWatcherVerdict() (*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='hint' AND payload->>'type'=$2
ORDER BY id DESC LIMIT 1`, s.expID, WatcherVerdictType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil || len(nodes) == 0 {
		return nil, err
	}
	return nodes[0], nil
}
