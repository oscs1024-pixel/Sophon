package agent

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"sophon/internal/execctx"
)

type fakeReadGuardTool struct {
	mu      sync.Mutex
	name    string
	results []string
	calls   int
}

func (t *fakeReadGuardTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: t.name}, nil
}

func (t *fakeReadGuardTool) InvokableRun(
	context.Context,
	string,
	...tool.Option,
) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	index := t.calls
	t.calls++
	if len(t.results) == 0 {
		return "", nil
	}
	if index >= len(t.results) {
		index = len(t.results) - 1
	}
	return t.results[index], nil
}

func TestPlannerReadGuardBlocksRepeatedSnapshotWithoutFailingRun(t *testing.T) {
	ctx := execctx.WithSubagent(context.Background(), execctx.SubagentInfo{
		Kind: "planner",
		Name: "Planner",
	})
	ctx = withSubagentReadGuard(ctx)
	target := &fakeReadGuardTool{
		name:    "project_mission_state",
		results: []string{"same-snapshot", "same-snapshot"},
	}
	wrapped := wrapSubagentReadGuardTools(ctx, []tool.BaseTool{target})
	if len(wrapped) != 1 {
		t.Fatalf("工具未包装: %d", len(wrapped))
	}
	invokable, ok := wrapped[0].(tool.InvokableTool)
	if !ok {
		t.Fatal("包装工具不可调用")
	}
	if result, err := invokable.InvokableRun(ctx, `{}`); err != nil ||
		result != "same-snapshot" {
		t.Fatalf("首次读取失败: %q %v", result, err)
	}
	result, err := invokable.InvokableRun(ctx, `{}`)
	if err != nil {
		t.Fatalf("重复快照不应中断 Planner: %v", err)
	}
	header, body, ok := parseToolResult(result)
	if !ok || header.Status != toolResultStatusBlocked ||
		header.ErrorClass != toolErrorPolicy {
		t.Fatalf("重复快照应返回 blocked 工具结果: %#v %q", header, result)
	}
	if !strings.Contains(body, "已读取相同快照") ||
		!strings.Contains(body, "plannerReadBlocked=true") {
		t.Fatalf("重复快照缺少阻止标记: %q", body)
	}
}

func TestPlannerReadGuardAllowsChangedSnapshot(t *testing.T) {
	ctx := execctx.WithSubagent(context.Background(), execctx.SubagentInfo{
		Kind: "planner",
		Name: "Planner",
	})
	ctx = withSubagentReadGuard(ctx)
	target := &fakeReadGuardTool{
		name:    "project_mission_state",
		results: []string{"snapshot-a", "snapshot-b"},
	}
	invokable := wrapSubagentReadGuardTools(ctx, []tool.BaseTool{target})[0].(tool.InvokableTool)
	if result, err := invokable.InvokableRun(ctx, `{}`); err != nil ||
		result != "snapshot-a" {
		t.Fatalf("首次读取失败: %q %v", result, err)
	}
	if result, err := invokable.InvokableRun(ctx, `{}`); err != nil ||
		result != "snapshot-b" {
		t.Fatalf("快照变化后应允许读取: %q %v", result, err)
	}
}

func TestPlannerReadGuardBlocksReadsBeyondBudget(t *testing.T) {
	ctx := execctx.WithSubagent(context.Background(), execctx.SubagentInfo{
		Kind: "planner",
		Name: "Planner",
	})
	ctx = withSubagentReadGuard(ctx)
	target := &fakeReadGuardTool{
		name:    "project_get",
		results: []string{"snapshot-a", "snapshot-b", "snapshot-c"},
	}
	invokable := wrapSubagentReadGuardTools(ctx, []tool.BaseTool{target})[0].(tool.InvokableTool)
	for index := 0; index < plannerSupplementalReadLimit; index++ {
		if _, err := invokable.InvokableRun(ctx, `{"id":"same"}`); err != nil {
			t.Fatalf("第 %d 次读取不应失败: %v", index+1, err)
		}
	}
	result, err := invokable.InvokableRun(ctx, `{"id":"same"}`)
	if err != nil {
		t.Fatalf("超预算读取不应中断 Planner: %v", err)
	}
	header, body, ok := parseToolResult(result)
	if !ok || header.Status != toolResultStatusBlocked ||
		header.ErrorClass != toolErrorPolicy {
		t.Fatalf("超预算读取应返回 blocked 工具结果: %#v %q", header, result)
	}
	if !strings.Contains(body, "readBudgetExceeded=true") ||
		!strings.Contains(body, "toolExecuted=false") {
		t.Fatalf("超预算读取缺少阻止标记: %q", body)
	}
}
