package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPickHITLToolsSemantics(t *testing.T) {
	t.Setenv("SOPHON_HITL_TOOLS", "")

	// 未配置 tools（nil）→ 使用内置高风险清单
	configured := pickHITLTools(nil)
	for _, tool := range []string{"exec", "execute-python-script", "install-python-package"} {
		if !strings.Contains(configured, tool) {
			t.Fatalf("默认审批清单缺少 %s：%s", tool, configured)
		}
	}

	// 显式空列表 → 空字符串，表示所有工具都需要审批
	if empty := pickHITLTools([]string{}); empty != "" {
		t.Fatalf("显式空列表应返回空字符串，实际 %q", empty)
	}

	// 显式列表 → 原样（去空白）
	if custom := pickHITLTools([]string{" calculator ", "", "nmap"}); custom != "calculator,nmap" {
		t.Fatalf("显式列表处理不正确：%q", custom)
	}

	// 环境变量优先级最高
	t.Setenv("SOPHON_HITL_TOOLS", "exec,calculator")
	if fromEnv := pickHITLTools([]string{"nmap"}); fromEnv != "exec,calculator" {
		t.Fatalf("环境变量应覆盖配置：%q", fromEnv)
	}
}

func TestNormalizeAgentMaxHypotheses(t *testing.T) {
	cases := []struct {
		input int
		want  int
	}{
		{0, 0},
		{-1, 0},
		{1, 1},
		{200, 200},
		{2000, 2000},
		{5000, 2000},
	}
	for _, item := range cases {
		if got := normalizeAgentMaxHypotheses(item.input); got != item.want {
			t.Fatalf("normalizeAgentMaxHypotheses(%d) = %d, want %d", item.input, got, item.want)
		}
	}
}

func TestMultiProfileFeatureFlagDefaultAndEnvironmentOverride(t *testing.T) {
	t.Setenv("SOPHON_MULTI_PROFILE_ENABLED", "")
	if pickBool("SOPHON_MULTI_PROFILE_ENABLED", nil, false) {
		t.Fatal("Multi Profile 默认必须关闭")
	}
	t.Setenv("SOPHON_MULTI_PROFILE_ENABLED", "true")
	if !pickBool("SOPHON_MULTI_PROFILE_ENABLED", nil, false) {
		t.Fatal("环境变量应能启用 Multi Profile")
	}
}

func TestZeroAgentLimitsRemainUnlimited(t *testing.T) {
	t.Setenv("SOPHON_AGENT_MAX_TURN_TOKENS", "")
	t.Setenv("SOPHON_AGENT_MAX_ITERATIONS", "")
	t.Setenv("SOPHON_AGENT_MAX_TOOL_CALLS", "")
	t.Setenv("SOPHON_AGENT_MAX_HYPOTHESES", "")
	t.Setenv("SOPHON_AGENT_SUBAGENT_MAX_TOOL_CALLS", "")
	zero := 0
	if got := pickIntAllowZero("SOPHON_AGENT_MAX_TURN_TOKENS", &zero, 40); got != 0 {
		t.Fatalf("Token 0 应为不限，实际 %d", got)
	}
	if got := pickIntAllowZero("SOPHON_AGENT_MAX_ITERATIONS", &zero, 40); got != 0 {
		t.Fatalf("迭代 0 应为不限，实际 %d", got)
	}
	if got := pickIntAllowZero("SOPHON_AGENT_MAX_TOOL_CALLS", &zero, 500); got != 0 {
		t.Fatalf("工具调用 0 应为不限，实际 %d", got)
	}
	if got := normalizeAgentMaxHypotheses(pickIntAllowZero("SOPHON_AGENT_MAX_HYPOTHESES", &zero, 200)); got != 0 {
		t.Fatalf("假设 0 应为不限，实际 %d", got)
	}
	if got := normalizeSubagentMaxToolCalls(
		pickIntAllowZero("SOPHON_AGENT_SUBAGENT_MAX_TOOL_CALLS", &zero, 80),
	); got != 0 {
		t.Fatalf("Worker 工具调用 0 应为不限，实际 %d", got)
	}
}

func TestNormalizeSubagentBudgets(t *testing.T) {
	if got := normalizeSubagentMaxConcurrency(0); got != 3 {
		t.Fatalf("默认子 Agent 并发数错误: %d", got)
	}
	if got := normalizeSubagentMaxConcurrency(3); got != 3 {
		t.Fatalf("子 Agent 并发数配置错误: %d", got)
	}
	if got := normalizeSubagentMaxConcurrency(17); got != 16 {
		t.Fatalf("子 Agent 并发数上限错误: %d", got)
	}
	if got := normalizeSubagentMaxToolCalls(0); got != 0 {
		t.Fatalf("工具调用预算 0 应为不限: %d", got)
	}
	if got := normalizeSubagentMaxToolCalls(999); got != 999 {
		t.Fatalf("工具调用预算上限错误: %d", got)
	}
	if got := normalizeSubagentMaxToolCalls(100000001); got != 100000000 {
		t.Fatalf("工具调用预算最大值错误: %d", got)
	}
	if got := normalizeSubagentMaxDuration(10); got != 60 {
		t.Fatalf("耗时预算下限错误: %d", got)
	}
	if got := normalizeSubagentMaxCPUSeconds(0); got != 900 {
		t.Fatalf("默认 CPU 预算错误: %d", got)
	}
	if got := normalizeSubagentMaxProcesses(0); got != 8 {
		t.Fatalf("默认进程预算错误: %d", got)
	}
}

func TestNormalizeActiveAssetWindow(t *testing.T) {
	cases := []struct {
		input int
		want  int
	}{
		{-1, 0},
		{0, 0},
		{1, 1},
		{2, 2},
		{3, 3},
		{maxConfigValueLimit + 1, maxConfigValueLimit},
	}
	for _, item := range cases {
		if got := normalizeActiveAssetWindow(item.input); got != item.want {
			t.Fatalf("normalizeActiveAssetWindow(%d) = %d, want %d", item.input, got, item.want)
		}
	}
}

func TestLoadWorkProfileBudgets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(`
agent:
  work_profile_budgets:
    web_pentest:
      minutes: 180
      hypotheses: 40
      active_hypotheses: 8
      worker_minutes: 0
      worker_tool_calls: 0
    source_audit:
      minutes: 0
      hypotheses: 0
      active_hypotheses: 6
      worker_minutes: 240
      worker_tool_calls: 900
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOPHON_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	web := cfg.WorkProfileBudgets["web_pentest"]
	if web.Minutes == nil || *web.Minutes != 180 ||
		web.Hypotheses == nil || *web.Hypotheses != 40 ||
		web.ActiveHypotheses == nil || *web.ActiveHypotheses != 8 {
		t.Fatalf("Web 场景预算解析错误: %+v", web)
	}
	source := cfg.WorkProfileBudgets["source_audit"]
	if source.WorkerMinutes == nil || *source.WorkerMinutes != 240 ||
		source.WorkerToolCalls == nil || *source.WorkerToolCalls != 900 {
		t.Fatalf("源码审计场景预算解析错误: %+v", source)
	}
}

func TestDefaultStorageIncludesToolJobs(t *testing.T) {
	category, ok := defaultStorageConfig().Categories["tool_jobs"]
	if !ok || !category.Enabled || category.RetentionDays <= 0 {
		t.Fatalf("tool_jobs 存储清理默认配置缺失: %+v", category)
	}
}

func TestRoleModelConfigurationFallbackAndEnvironmentOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(`
agent:
  llm:
    model: base-model
    main_model: main-file
    planner_model: planner-file
    worker_model: worker-file
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOPHON_CONFIG", path)
	t.Setenv("SOPHON_LLM_MODEL", "")
	t.Setenv("SOPHON_LLM_MAIN_MODEL", "")
	t.Setenv("SOPHON_LLM_PLANNER_MODEL", "")
	t.Setenv("SOPHON_LLM_WORKER_MODEL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MainModel != "main-file" ||
		cfg.PlannerModel != "planner-file" ||
		cfg.WorkerModel != "worker-file" {
		t.Fatalf("分角色模型文件配置错误: %+v", cfg)
	}

	t.Setenv("SOPHON_LLM_MAIN_MODEL", "main-env")
	t.Setenv("SOPHON_LLM_PLANNER_MODEL", "planner-env")
	t.Setenv("SOPHON_LLM_WORKER_MODEL", "worker-env")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MainModel != "main-env" ||
		cfg.PlannerModel != "planner-env" ||
		cfg.WorkerModel != "worker-env" {
		t.Fatalf("分角色模型环境变量覆盖错误: %+v", cfg)
	}
}

func TestRoleModelConfigurationFallsBackToDefaultModel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(`
agent:
  llm:
    model: shared-model
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOPHON_CONFIG", path)
	t.Setenv("SOPHON_LLM_MODEL", "")
	t.Setenv("SOPHON_LLM_MAIN_MODEL", "")
	t.Setenv("SOPHON_LLM_PLANNER_MODEL", "")
	t.Setenv("SOPHON_LLM_WORKER_MODEL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLMModel != "shared-model" ||
		cfg.MainModel != "" ||
		cfg.PlannerModel != "" ||
		cfg.WorkerModel != "" {
		t.Fatalf("未显式配置角色模型时应保留空覆盖值: %+v", cfg)
	}
}
