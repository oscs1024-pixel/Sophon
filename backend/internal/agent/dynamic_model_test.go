package agent

import (
	"context"
	"testing"

	"github.com/cloudwego/eino/schema"
)

func TestDynamicModelUsesLatestServiceModelAfterReload(t *testing.T) {
	first := &recordingModel{}
	second := &recordingModel{}
	service := &Service{model: first}
	dynamic := service.dynamicModelForRole("main")
	ctx := context.Background()

	if _, err := dynamic.Generate(ctx, []*schema.Message{schema.UserMessage("first")}); err != nil {
		t.Fatal(err)
	}
	if len(first.inputs) != 1 || len(second.inputs) != 0 {
		t.Fatalf("首次调用未使用当前模型: first=%d second=%d", len(first.inputs), len(second.inputs))
	}

	service.mu.Lock()
	service.model = second
	service.mu.Unlock()
	if _, err := dynamic.Generate(ctx, []*schema.Message{schema.UserMessage("second")}); err != nil {
		t.Fatal(err)
	}
	if len(first.inputs) != 1 || len(second.inputs) != 1 {
		t.Fatalf("热更新后仍使用旧模型: first=%d second=%d", len(first.inputs), len(second.inputs))
	}
}

func TestDynamicModelRebindsToolsAfterReload(t *testing.T) {
	first := &recordingModel{}
	second := &recordingModel{}
	service := &Service{model: first}
	dynamic := service.dynamicModelForRole("main")
	withTools, err := dynamic.WithTools([]*schema.ToolInfo{{Name: "test_tool"}})
	if err != nil {
		t.Fatal(err)
	}
	service.mu.Lock()
	service.model = second
	service.mu.Unlock()
	if _, err := withTools.Generate(
		context.Background(),
		[]*schema.Message{schema.UserMessage("tool")},
	); err != nil {
		t.Fatal(err)
	}
	if len(first.inputs) != 0 || len(second.inputs) != 1 {
		t.Fatalf("工具绑定未跟随热更新模型: first=%d second=%d", len(first.inputs), len(second.inputs))
	}
}
