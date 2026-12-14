package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cloudwego/eino/schema"
)

func TestModelTimeBudgetWarnsAtCheckpointAndFinalWindow(t *testing.T) {
	state := &modelTimeBudgetState{
		startedAt: time.Now().Add(-80 * time.Second),
		total:     100 * time.Second,
	}
	ctx := context.WithValue(context.Background(), modelTimeBudgetKey{}, state)
	input := []*schema.Message{schema.UserMessage("task")}
	messages := withModelTimeBudgetWarning(ctx, input)
	if len(messages) != 2 || !strings.Contains(messages[1].Content, "运行时间预算检查点") {
		t.Fatalf("80%% 检查点提醒错误: %+v", messages)
	}
	state.startedAt = time.Now().Add(-96 * time.Second)
	messages = withModelTimeBudgetWarning(ctx, input)
	if len(messages) != 2 || !strings.Contains(messages[1].Content, "运行时间预算收尾") {
		t.Fatalf("95%% 收尾提醒错误: %+v", messages)
	}
	if second := withModelTimeBudgetWarning(ctx, input); len(second) != 1 {
		t.Fatalf("同一运行只应提醒一次，实际 %+v", second)
	}
}

func TestFinalizeSubagentBudgetProducesDeterministicFallback(t *testing.T) {
	capture := &runCapture{
		toolCallCount:        3,
		completedToolResults: 2,
	}
	var service *Service
	result := service.finalizeSubagentBudget(
		context.Background(),
		"worker",
		"instruction",
		"task",
		nil,
		capture,
		context.DeadlineExceeded,
	)
	if !strings.Contains(result, "3 次工具调用") ||
		!strings.Contains(result, "运行时间预算已耗尽") {
		t.Fatalf("强制总结兜底内容错误: %s", result)
	}
}
