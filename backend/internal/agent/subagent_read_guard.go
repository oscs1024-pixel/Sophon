package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"sophon/internal/execctx"
)

type subagentReadGuardState struct {
	mu        sync.Mutex
	seen      map[string]string
	readCalls int
}

type subagentReadGuardKey struct{}

const plannerSupplementalReadLimit = 2

type subagentReadGuardedTool struct {
	inner tool.BaseTool
	name  string
	state *subagentReadGuardState
}

func withSubagentReadGuard(ctx context.Context) context.Context {
	return context.WithValue(ctx, subagentReadGuardKey{}, &subagentReadGuardState{
		seen: map[string]string{},
	})
}

func subagentReadGuardFromContext(ctx context.Context) *subagentReadGuardState {
	state, _ := ctx.Value(subagentReadGuardKey{}).(*subagentReadGuardState)
	return state
}

func wrapSubagentReadGuardTools(ctx context.Context, items []tool.BaseTool) []tool.BaseTool {
	info, ok := execctx.Subagent(ctx)
	if !ok || !strings.EqualFold(strings.TrimSpace(info.Kind), "planner") {
		return items
	}
	state := subagentReadGuardFromContext(ctx)
	if state == nil {
		return items
	}
	wrapped := make([]tool.BaseTool, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		toolInfo, err := item.Info(ctx)
		if err != nil || toolInfo == nil {
			continue
		}
		name := strings.TrimSpace(toolInfo.Name)
		if !isWorkerStateReadTool(name) {
			wrapped = append(wrapped, item)
			continue
		}
		wrapped = append(wrapped, &subagentReadGuardedTool{
			inner: item,
			name:  name,
			state: state,
		})
	}
	return wrapped
}

func (t *subagentReadGuardedTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	return t.inner.Info(ctx)
}

func (t *subagentReadGuardedTool) MCPServerName() string {
	if named, ok := t.inner.(serverNamedTool); ok {
		return named.MCPServerName()
	}
	return ""
}

func (t *subagentReadGuardedTool) InvokableRun(
	ctx context.Context,
	argumentsInJSON string,
	options ...tool.Option,
) (string, error) {
	t.state.mu.Lock()
	if t.state.readCalls >= plannerSupplementalReadLimit {
		t.state.mu.Unlock()
		return renderPlannerReadBlockedResult(
			t.name,
			fmt.Sprintf(
				"Planner 本轮补充读取已达到上限（%d 次），工具 %s 未执行",
				plannerSupplementalReadLimit,
				t.name,
			),
			"plannerReadBlocked=true\nreadBudgetExceeded=true\ntoolExecuted=false",
		), nil
	}
	t.state.readCalls++
	t.state.mu.Unlock()

	result, err := invokeTool(ctx, t.inner, argumentsInJSON, options...)
	if err != nil {
		return result, err
	}
	resultHash := hashSubagentReadResult(result, err)
	key := hashSubagentReadCall(t.name, argumentsInJSON)
	t.state.mu.Lock()
	previousHash := t.state.seen[key]
	if previousHash == "" || previousHash != resultHash {
		t.state.seen[key] = resultHash
	}
	t.state.mu.Unlock()
	if previousHash != "" && previousHash == resultHash {
		return renderPlannerReadBlockedResult(
			t.name,
			fmt.Sprintf("Planner 本轮已读取相同快照，工具 %s 的重复结果未采用", t.name),
			"plannerReadBlocked=true\nsnapshotUnchanged=true\ntoolExecuted=false",
		), nil
	}
	return result, nil
}

func renderPlannerReadBlockedResult(toolName, detail, markers string) string {
	detail = strings.TrimSpace(detail)
	if markers = strings.TrimSpace(markers); markers != "" {
		detail += "\n" + markers
	}
	return renderToolError(
		toolName,
		toolErrorPolicy,
		detail,
		false,
		[]string{
			"不要重复读取相同快照或继续补查；使用已注入态势和已返回结果继续决策",
			"立即创建意图、更新 Todo、证明 Goal、明确等待或结束本轮",
		},
	)
}

func hashSubagentReadCall(name string, arguments string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(name) + "\x00" + strings.TrimSpace(arguments)))
	return hex.EncodeToString(sum[:])
}

func hashSubagentReadResult(result string, err error) string {
	value := result
	if err != nil {
		value += "\x00error:" + err.Error()
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
