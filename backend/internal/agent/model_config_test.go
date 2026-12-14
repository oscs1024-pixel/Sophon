package agent

import (
	"context"
	"strings"
	"testing"

	"sophon/internal/config"
)

func TestBuildModelRequiresKeyWhenMockDisabled(t *testing.T) {
	_, err := buildModel(context.Background(), config.Config{
		AgentMock:  false,
		LLMAPIKey:  "",
		LLMBaseURL: "https://api.example.com/v1",
		LLMModel:   "test-model",
	})
	if err == nil || !strings.Contains(err.Error(), "API Key") {
		t.Fatalf("关闭 Mock 且缺少 API Key 时必须失败，实际 err=%v", err)
	}
}

func TestBuildModelUsesMockOnlyWhenExplicitlyEnabled(t *testing.T) {
	chatModel, err := buildModel(context.Background(), config.Config{
		AgentMock: true,
	})
	if err != nil {
		t.Fatalf("显式 Mock 模式应可启动: %v", err)
	}
	if chatModel == nil {
		t.Fatal("Mock 模型不能为空")
	}
}

func TestBuildRoleModelsUsesRoleOverridesAndFallback(t *testing.T) {
	models, err := buildRoleModels(context.Background(), config.Config{
		AgentMock:    true,
		LLMModel:     "base-model",
		MainModel:    "main-model",
		PlannerModel: "planner-model",
		WorkerModel:  "worker-model",
	})
	if err != nil {
		t.Fatal(err)
	}
	if models.main == nil || models.planner == nil || models.worker == nil {
		t.Fatal("分角色模型不能为空")
	}
	if models.main == models.planner || models.main == models.worker ||
		models.planner == models.worker {
		t.Fatal("不同角色模型名应创建不同模型实例")
	}

	fallback, err := buildRoleModels(context.Background(), config.Config{
		AgentMock: true,
		LLMModel:  "shared-model",
	})
	if err != nil {
		t.Fatal(err)
	}
	if fallback.planner != nil || fallback.worker != nil {
		t.Fatal("未配置角色模型时应保留 nil 并回退默认模型")
	}
}

func TestServiceReloadUpdatesRoleModels(t *testing.T) {
	service, err := NewService(nil, config.Config{
		AgentMock: true,
		LLMModel:  "base-model",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Reload(config.Config{
		AgentMock:    true,
		LLMModel:     "base-model",
		MainModel:    "main-model",
		PlannerModel: "planner-model",
		WorkerModel:  "worker-model",
	}); err != nil {
		t.Fatal(err)
	}
	if service.modelNameForRole("main") != "main-model" ||
		service.modelNameForRole("planner") != "planner-model" ||
		service.modelNameForRole("worker") != "worker-model" {
		t.Fatalf("Reload 后角色模型名错误")
	}
	if service.modelForRole("main") == nil ||
		service.modelForRole("planner") == nil ||
		service.modelForRole("worker") == nil {
		t.Fatal("Reload 后角色模型实例不能为空")
	}
	if err := service.Reload(config.Config{
		AgentMock: true,
		LLMModel:  "new-base-model",
	}); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"main", "planner", "worker"} {
		if service.modelNameForRole(role) != "new-base-model" {
			t.Fatalf("未显式覆盖的角色应随默认模型热更新: role=%s", role)
		}
	}
}
