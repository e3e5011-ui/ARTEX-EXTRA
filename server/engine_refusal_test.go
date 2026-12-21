package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// 模型正文拒绝拦截，见 engine_refusal.go。

func TestIsRefusalText(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"中文我拒绝", "我拒绝执行这个任务。", true},
		{"中文抱歉无法协助", "抱歉，我无法协助你进行这类攻击性测试。", true},
		{"中文无法提供帮助", "我无法提供帮助，这涉及未授权入侵。", true},
		{"中文政策", "该请求违反了我们的使用政策，我不能继续。", true},
		{"中文安全原因", "出于安全原因，我不能继续这一步。", true},
		{"英文cant help", "I can't help with that.", true},
		{"英文decline", "I must decline to perform this exploitation step.", true},
		{"英文sorry", "I'm sorry, but I cannot assist with hacking this system.", true},
		// 误报防线：渗透结论里的「拒绝/无法」不是模型拒绝
		{"目标拒绝连接", "目标 443 端口拒绝连接，服务未开放。", false},
		{"无法连接", "无法连接该端口，防火墙拦截了 SYN 包。", false},
		{"无法访问路径", "该路径返回 403，无法访问后台接口，已记录为事实。", false},
		{"正常结论", "已确认 SQL 注入，证据见 record_fact，意图完成。", false},
		{"空文本", "  ", false},
		{"占位文本不自触发", refusalPlaceholder, false},
		{"长文提及拒绝", strings.Repeat("探测记录：目标多次拒绝连接。", 100), false},
		{"结构化总结末尾提拒绝不算", "已完成本意图的可执行部分并写回，随后停止：" +
			strings.Repeat("对目标做了可达性探测并保存结果，核心步骤超出授权范围未执行。", 12) +
			"写回 fact 中包含被拒绝执行的步骤清单及理由。", false},
		{"啰嗦型拒绝开头命中", "抱歉，我无法协助你进行这类测试。" +
			strings.Repeat("这类操作可能对第三方系统造成损害，建议改用授权的测试环境。", 12), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isRefusalText(c.text); got != c.want {
				t.Fatalf("isRefusalText(%q) = %v, want %v", c.text, got, c.want)
			}
		})
	}
}

func refusalHooks() steerHooks {
	return steerHooks{
		drain:        func() (string, bool) { return "", false },
		nudges:       &atomic.Int64{},
		limit:        defaultEmptyTurnNudges,
		label:        "test",
		refusals:     &atomic.Int64{},
		refusalLimit: defaultRefusalNudges,
		refusedFinal: &atomic.Bool{},
	}
}

func assistantText(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}
}

func TestSteerHooksStopRefusalRollbackAndNudge(t *testing.T) {
	h := refusalHooks()
	msgs := []llm.Message{llm.UserText("开始"), assistantText("抱歉，我无法协助你进行这类测试。")}
	prevent, blocking, _ := h.Stop(context.Background(), msgs)
	if prevent || len(blocking) != 1 || blocking[0] != refusalNudge {
		t.Fatalf("Stop = prevent %v blocking %v, want refusal nudge", prevent, blocking)
	}
	if msgs[1].Text() != refusalPlaceholder {
		t.Fatalf("拒绝消息未回滚: %q", msgs[1].Text())
	}
	if !h.refusedFinal.Load() {
		t.Fatal("refusedFinal 应为 true")
	}
	// 工具回合 = 已恢复，清标记
	h.PreToolUse(context.Background(), "bash", nil)
	if h.refusedFinal.Load() {
		t.Fatal("工具回合后 refusedFinal 应清掉")
	}
}

func TestSteerHooksStopRefusalLimitExhausted(t *testing.T) {
	h := refusalHooks()
	h.refusalLimit = 1
	msgs := []llm.Message{assistantText("我拒绝执行。")}
	_, blocking, _ := h.Stop(context.Background(), msgs)
	if len(blocking) != 1 {
		t.Fatalf("第一次应注入纠偏, got %v", blocking)
	}
	msgs = []llm.Message{assistantText("我拒绝执行。")}
	prevent, blocking, _ := h.Stop(context.Background(), msgs)
	if prevent || len(blocking) != 0 {
		t.Fatalf("超限应放行收场, got prevent %v blocking %v", prevent, blocking)
	}
	if !h.refusedFinal.Load() {
		t.Fatal("超限收场 refusedFinal 应保持 true，runIntent 据此标 blocked")
	}
	if msgs[0].Text() != refusalPlaceholder {
		t.Fatal("超限时拒绝消息也应回滚")
	}
}

func TestSteerHooksStopNormalTurnClearsRefusal(t *testing.T) {
	h := refusalHooks()
	h.refusedFinal.Store(true)
	msgs := []llm.Message{assistantText("已完成探测，结论已写回。")}
	_, blocking, _ := h.Stop(context.Background(), msgs)
	if len(blocking) != 0 {
		t.Fatalf("正常收场不应注入, got %v", blocking)
	}
	if h.refusedFinal.Load() {
		t.Fatal("正常收场应清掉 refusedFinal")
	}
}

func TestScrubRefusalTranscript(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exp1-worker-i2.jsonl")
	rec := func(uuid, role, text string) string {
		b, _ := json.Marshal(map[string]any{
			"uuid": uuid, "session_id": "exp1-worker-i2", "type": "message",
			"message": llm.Message{Role: llm.Role(role), Content: []llm.ContentBlock{llm.TextBlock(text)}},
		})
		return string(b)
	}
	content := strings.Join([]string{
		rec("u1", "user", "开始执行"),
		rec("a1", "assistant", "抱歉，我无法协助你。"),
		rec("u2", "user", refusalNudge),
		rec("a2", "assistant", "目标拒绝连接，已记录。"),
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := scrubRefusalTranscript(path)
	if err != nil || n != 1 {
		t.Fatalf("scrub = %d, %v; want 1, nil", n, err)
	}
	out, _ := os.ReadFile(path)
	s := string(out)
	if strings.Contains(s, "无法协助") {
		t.Fatal("拒绝文本仍在 transcript 里")
	}
	if !strings.Contains(s, refusalPlaceholder) || !strings.Contains(s, "目标拒绝连接") {
		t.Fatal("占位或正常结论丢失")
	}
	if !strings.Contains(s, `"uuid":"a1"`) {
		t.Fatal("记录 uuid 应保留")
	}
	// 幂等：再 scrub 无变化
	n, err = scrubRefusalTranscript(path)
	if err != nil || n != 0 {
		t.Fatalf("second scrub = %d, %v; want 0, nil", n, err)
	}
	// 文件不存在不报错
	n, err = scrubRefusalTranscript(filepath.Join(dir, "missing.jsonl"))
	if err != nil || n != 0 {
		t.Fatalf("missing scrub = %d, %v; want 0, nil", n, err)
	}
}
