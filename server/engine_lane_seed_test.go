package server

// DefaultHybridSeed 的单元测试：不依赖 Postgres。通过注入 seedTarget 桩隔离出
// "opt-in 门控 + 目标派生"这段纯逻辑，断言未选入时 ok=false(行为与接线前一致)、
// 选入后 ok=true 并给出 baseURL + 根 web 资产 id。

import (
	"os"
	"testing"
)

func TestDefaultHybridSeedGatedOffByDefault(t *testing.T) {
	os.Unsetenv(HybridSeedEnvVar)
	e := &Engine{seedTarget: func(int64) ([]string, []HybridWebAsset) {
		return []string{"typemoon.cloud"}, []HybridWebAsset{{ID: 2586, URL: "https://extra.typemoon.cloud"}}
	}}
	// 未选入(无标记、无环境变量)：绝不播种，与既有任务逐字一致。
	base, ids, ok := e.DefaultHybridSeed(&Task{ID: "7", Remark: "普通任务"})
	if ok || base != "" || ids != nil {
		t.Fatalf("未选入的任务必须返回 ok=false: base=%q ids=%v ok=%v", base, ids, ok)
	}
}

func TestDefaultHybridSeedOptInByRemarkMarker(t *testing.T) {
	os.Unsetenv(HybridSeedEnvVar)
	e := &Engine{seedTarget: func(int64) ([]string, []HybridWebAsset) {
		return []string{"typemoon.cloud"}, []HybridWebAsset{
			{ID: 2586, URL: "https://extra.typemoon.cloud"},
			{ID: 2587, URL: "https://extra.typemoon.cloud/kiosk"}, // 同主机 → 同为根 web 资产
			{ID: 2600, URL: "https://muse.typemoon.cloud"},        // 异主机 → 不计入
		}
	}}
	base, ids, ok := e.DefaultHybridSeed(&Task{ID: "7", Remark: "渗透 " + HybridSeedMarker})
	if !ok {
		t.Fatal("带标记的任务应选入播种")
	}
	if base != "https://extra.typemoon.cloud" {
		t.Fatalf("baseURL 派生错误: %q", base)
	}
	if len(ids) != 2 || ids[0] != 2586 || ids[1] != 2587 {
		t.Fatalf("根 web 资产 id 应为同主机的 [2586 2587]: %v", ids)
	}
}

func TestDefaultHybridSeedOptInByEnv(t *testing.T) {
	t.Setenv(HybridSeedEnvVar, "1")
	e := &Engine{seedTarget: func(int64) ([]string, []HybridWebAsset) {
		return []string{"typemoon.cloud"}, nil // 没有 web 资产 → 用 scope 根域按 https 兜底
	}}
	base, ids, ok := e.DefaultHybridSeed(&Task{ID: "7", Remark: "无标记也选入"})
	if !ok || base != "https://typemoon.cloud" || len(ids) != 0 {
		t.Fatalf("环境变量选入 + 根域兜底派生错误: base=%q ids=%v ok=%v", base, ids, ok)
	}
}

func TestDefaultHybridSeedFalseWhenNoTarget(t *testing.T) {
	t.Setenv(HybridSeedEnvVar, "1")
	e := &Engine{seedTarget: func(int64) ([]string, []HybridWebAsset) { return nil, nil }}
	if base, ids, ok := e.DefaultHybridSeed(&Task{ID: "7"}); ok || base != "" || ids != nil {
		t.Fatalf("派生不出任何目标时必须 ok=false: base=%q ids=%v ok=%v", base, ids, ok)
	}
	// 非法 task id 同样不播种。
	if _, _, ok := e.DefaultHybridSeed(&Task{ID: "not-a-number", Remark: HybridSeedMarker}); ok {
		t.Fatal("非法 task id 不应播种")
	}
}

func TestDeriveHybridSeedTargetPrefersHTTPAssetOverRoot(t *testing.T) {
	// 有 web 资产时忽略根域，用资产自己的 http(s) URL；绝不自造协议。
	base, ids, ok := deriveHybridSeedTarget(
		[]string{"example.com"},
		[]HybridWebAsset{{ID: 5, URL: "ftp://skip.me"}, {ID: 9, URL: "http://app.example.com:8080"}},
	)
	if !ok || base != "http://app.example.com:8080" {
		t.Fatalf("应优先取 http(s) 资产 URL: base=%q ok=%v", base, ok)
	}
	if len(ids) != 1 || ids[0] != 9 {
		t.Fatalf("根 web 资产 id 错误: %v", ids)
	}
}
