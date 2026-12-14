package agent

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

type modelTimeBudgetKey struct{}

type modelTimeBudgetState struct {
	mu                 sync.Mutex
	startedAt          time.Time
	total              time.Duration
	checkpointWarned   bool
	finalizationWarned bool
}

func withModelTimeBudget(ctx context.Context, total time.Duration) context.Context {
	if total <= 0 {
		return ctx
	}
	return context.WithValue(ctx, modelTimeBudgetKey{}, &modelTimeBudgetState{
		startedAt: time.Now(),
		total:     total,
	})
}

func modelTimeBudgetFromContext(ctx context.Context) *modelTimeBudgetState {
	state, _ := ctx.Value(modelTimeBudgetKey{}).(*modelTimeBudgetState)
	return state
}

func wrapModelTimeBudget(inner model.ToolCallingChatModel) model.ToolCallingChatModel {
	if inner == nil {
		return nil
	}
	return &modelTimeBudget{inner: inner}
}

type modelTimeBudget struct {
	inner model.ToolCallingChatModel
}

func (m *modelTimeBudget) WithTools(
	tools []*schema.ToolInfo,
) (model.ToolCallingChatModel, error) {
	inner, err := m.inner.WithTools(tools)
	if err != nil {
		return nil, err
	}
	return &modelTimeBudget{inner: inner}, nil
}

func (m *modelTimeBudget) Generate(
	ctx context.Context,
	input []*schema.Message,
	opts ...model.Option,
) (*schema.Message, error) {
	return m.inner.Generate(ctx, withModelTimeBudgetWarning(ctx, input), opts...)
}

func (m *modelTimeBudget) Stream(
	ctx context.Context,
	input []*schema.Message,
	opts ...model.Option,
) (*schema.StreamReader[*schema.Message], error) {
	return m.inner.Stream(ctx, withModelTimeBudgetWarning(ctx, input), opts...)
}

func withModelTimeBudgetWarning(
	ctx context.Context,
	input []*schema.Message,
) []*schema.Message {
	state := modelTimeBudgetFromContext(ctx)
	if state == nil {
		return input
	}
	state.mu.Lock()
	elapsed := time.Since(state.startedAt)
	remaining := state.total - elapsed
	checkpointThreshold := state.total * 80 / 100
	finalThreshold := state.total * 95 / 100
	finalWindow := max(30*time.Second, state.total*5/100)
	if remaining > finalWindow {
		finalThreshold = state.total - finalWindow
	}
	checkpointDue := !state.checkpointWarned && elapsed >= checkpointThreshold
	finalDue := !state.finalizationWarned && elapsed >= finalThreshold
	if checkpointDue {
		state.checkpointWarned = true
	}
	if finalDue {
		state.finalizationWarned = true
	}
	total := state.total
	state.mu.Unlock()
	if !checkpointDue && !finalDue {
		return input
	}
	messages := append([]*schema.Message(nil), input...)
	if checkpointDue && !finalDue {
		messages = append(messages, schema.UserMessage(fmt.Sprintf(
			"【运行时间预算检查点】本 Agent 时间预算 %s，已使用约 %s，剩余约 %s。立即调用 task_checkpoint_write/task_plan_update 或对应项目工具保存阶段成果、已验证结论、关键证据、阻塞和下一步；不要回读全部历史。",
			formatTimeBudget(total),
			formatTimeBudget(elapsed),
			formatTimeBudget(max(remaining, 0)),
		)))
	}
	if finalDue {
		messages = append(messages, schema.UserMessage(fmt.Sprintf(
			"【运行时间预算收尾】本 Agent 即将到达硬超时，剩余约 %s。立即停止扩展和低价值尝试，禁止调用新的执行工具；先写回当前事实、测试结果、漏洞证据和假设终态，再直接生成可交付总结。不得把时间预算写成目标安全或漏洞不存在的证据。",
			formatTimeBudget(max(remaining, 0)),
		)))
	}
	return messages
}

func formatTimeBudget(value time.Duration) string {
	if value < 0 {
		value = 0
	}
	if value < time.Minute {
		return fmt.Sprintf("%d 秒", int(value/time.Second))
	}
	return fmt.Sprintf("%d 分 %d 秒", int(value/time.Minute), int((value%time.Minute)/time.Second))
}
