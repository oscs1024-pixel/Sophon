package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentpkg "sophon/internal/agent"
	"sophon/internal/config"
	"sophon/internal/storage"
	"sophon/internal/task"
	"sophon/internal/workprofile"

	"github.com/gin-gonic/gin"
)

func writeEnvLockTestConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("写入测试配置失败: %v", err)
	}
	return path
}

func performSettingsUpdate(t *testing.T, handler *SettingsHandler, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PUT("/settings/ai", handler.Update)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/settings/ai", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(recorder, request)
	return recorder
}

func performStorageUpdate(t *testing.T, handler *StorageHandler, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PUT("/settings/storage", handler.Update)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/settings/storage", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(recorder, request)
	return recorder
}

func responseCode(t *testing.T, recorder *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("解析响应失败: %v, body=%s", err, recorder.Body.String())
	}
	return payload.Code
}

func TestSettingsUpdateAllowsPartialSaveWithEnvLockedField(t *testing.T) {
	t.Setenv("SOPHON_LLM_MODEL", "env-model")
	path := writeEnvLockTestConfig(t, "agent:\n  llm:\n    model: file-model\n    timeout_seconds: 120\n  context_max_chars: 24000\n")
	handler := &SettingsHandler{
		cfg: config.Config{
			ConfigPath:           path,
			LLMProvider:          "openai_compatible",
			LLMModel:             "env-model",
			LLMTimeoutSeconds:    120,
			AgentContextMaxChars: 24000,
		},
		configPath: path,
	}

	recorder := performSettingsUpdate(t, handler, `{"llm":{"model":"env-model"},"agent":{"contextMaxChars":30000}}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "context_max_chars: 30000") {
		t.Fatalf("未锁定的字段应保存成功: %s", raw)
	}
	if !strings.Contains(string(raw), "model: file-model") {
		t.Fatalf("环境变量锁定的字段不应写入配置文件: %s", raw)
	}
}

func TestSettingsUpdateRejectsChangedEnvLockedField(t *testing.T) {
	t.Setenv("SOPHON_LLM_MODEL", "env-model")
	path := writeEnvLockTestConfig(t, "agent:\n  llm:\n    model: file-model\n    timeout_seconds: 120\n  context_max_chars: 24000\n")
	handler := &SettingsHandler{
		cfg: config.Config{
			ConfigPath:           path,
			LLMProvider:          "openai_compatible",
			LLMModel:             "env-model",
			LLMTimeoutSeconds:    120,
			AgentContextMaxChars: 24000,
		},
		configPath: path,
	}

	recorder := performSettingsUpdate(t, handler, `{"llm":{"model":"other-model"},"agent":{"contextMaxChars":30000}}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	if code := responseCode(t, recorder); code != "settings_env_locked" {
		t.Fatalf("期望错误码 settings_env_locked，实际 %s", code)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "context_max_chars: 24000") || !strings.Contains(string(raw), "model: file-model") {
		t.Fatalf("被拒绝的请求不应写入任何字段: %s", raw)
	}
}

func TestSettingsUpdateSavesMaxHypotheses(t *testing.T) {
	path := writeEnvLockTestConfig(t, "agent:\n  max_iterations: 40\n")
	handler := &SettingsHandler{
		cfg: config.Config{
			ConfigPath:         path,
			AgentMaxIterations: 40,
			AgentMaxHypotheses: 200,
		},
		configPath: path,
	}
	recorder := performSettingsUpdate(t, handler, `{"agent":{"maxHypotheses":300}}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "max_hypotheses: 300") {
		t.Fatalf("活跃假设上限未写入配置: %s", raw)
	}
}

func TestSettingsUpdateSavesWorkProfileBudgets(t *testing.T) {
	path := writeEnvLockTestConfig(t, "agent:\n  max_iterations: 40\n")
	handler := &SettingsHandler{
		cfg: config.Config{
			ConfigPath:         path,
			AgentMaxIterations: 40,
		},
		configPath: path,
	}
	budgets := map[string]interface{}{}
	for _, id := range workprofile.ConfigurableProfileIDs() {
		budgets[id] = map[string]int{
			"minutes":          180,
			"hypotheses":       40,
			"activeHypotheses": 8,
			"workerMinutes":    120,
			"workerToolCalls":  600,
		}
	}
	body, err := json.Marshal(map[string]interface{}{
		"agent": map[string]interface{}{"workProfileBudgets": budgets},
	})
	if err != nil {
		t.Fatal(err)
	}
	recorder := performSettingsUpdate(t, handler, string(body))
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	for _, expected := range []string{
		"work_profile_budgets:",
		"web_pentest:",
		"source_audit:",
		"active_hypotheses: 8",
		"worker_tool_calls: 600",
	} {
		if !strings.Contains(string(raw), expected) {
			t.Fatalf("场景预算未写入配置 %q: %s", expected, raw)
		}
	}
	if got := handler.cfg.WorkProfileBudgets[workprofile.WebPentest]; got.Minutes == nil ||
		*got.Minutes != 180 || got.ActiveHypotheses == nil || *got.ActiveHypotheses != 8 {
		t.Fatalf("场景预算未热更新到设置状态: %+v", got)
	}

	partial, err := json.Marshal(map[string]interface{}{
		"agent": map[string]interface{}{
			"workProfileBudgets": map[string]interface{}{
				workprofile.WebPentest: map[string]int{
					"minutes":          1,
					"hypotheses":       2,
					"activeHypotheses": 3,
					"workerMinutes":    4,
					"workerToolCalls":  5,
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	recorder = performSettingsUpdate(t, handler, string(partial))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("缺少场景应返回 400，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestSettingsWorkProfileBudgetsReloadRealAgentRegistry(t *testing.T) {
	path := writeEnvLockTestConfig(t, "agent:\n  mock: true\n  multi_profile_enabled: true\n")
	cfg := config.Config{
		ConfigPath:                 path,
		AgentMock:                  true,
		LLMModel:                   "mock-model",
		MultiProfileEnabled:        true,
		AgentMaxIterations:         40,
		AgentMaxConcurrentSessions: 5,
	}
	service, err := agentpkg.NewService(nil, cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := &SettingsHandler{
		cfg:        cfg,
		agent:      service,
		configPath: path,
	}
	budgets := map[string]interface{}{}
	for _, id := range workprofile.ConfigurableProfileIDs() {
		budgets[id] = map[string]int{
			"minutes":          180,
			"hypotheses":       40,
			"activeHypotheses": 8,
			"workerMinutes":    120,
			"workerToolCalls":  600,
		}
	}
	body, err := json.Marshal(map[string]interface{}{
		"agent": map[string]interface{}{"workProfileBudgets": budgets},
	})
	if err != nil {
		t.Fatal(err)
	}
	recorder := performSettingsUpdate(t, handler, string(body))
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	effective := service.WorkProfileBudgets()
	for _, id := range workprofile.ConfigurableProfileIDs() {
		budget := effective[id]
		if budget.Minutes != 180 || budget.Hypotheses != 40 ||
			budget.ActiveHypotheses != 8 || budget.WorkerMinutes != 120 ||
			budget.WorkerToolCalls != 600 {
			t.Fatalf("场景 %s 未热更新到真实 Agent Registry: %+v", id, budget)
		}
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/settings/ai", handler.AIStatus)
	statusRecorder := httptest.NewRecorder()
	statusRequest := httptest.NewRequest(http.MethodGet, "/settings/ai", nil)
	router.ServeHTTP(statusRecorder, statusRequest)
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("读取设置失败: %d %s", statusRecorder.Code, statusRecorder.Body.String())
	}
	var statusPayload struct {
		Values struct {
			Agent struct {
				WorkProfileBudgets map[string]workprofile.Budget `json:"workProfileBudgets"`
			} `json:"agent"`
		} `json:"values"`
	}
	if err := json.Unmarshal(statusRecorder.Body.Bytes(), &statusPayload); err != nil {
		t.Fatal(err)
	}
	if got := statusPayload.Values.Agent.WorkProfileBudgets[workprofile.WebPentest]; got.Minutes != 180 {
		t.Fatalf("设置接口未返回热更新后的场景预算: %+v", got)
	}
}

func TestSettingsUpdateSavesUnlimitedWorkerToolCalls(t *testing.T) {
	path := writeEnvLockTestConfig(t, "agent:\n  max_iterations: 40\n")
	handler := &SettingsHandler{
		cfg: config.Config{
			ConfigPath:                path,
			AgentMaxIterations:        40,
			AgentSubagentMaxToolCalls: 80,
		},
		configPath: path,
	}
	recorder := performSettingsUpdate(t, handler, `{"agent":{"subagentMaxToolCalls":0}}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "subagent_max_tool_calls: 0") {
		t.Fatalf("Worker 工具调用不限配置未写入: %s", raw)
	}
	if handler.cfg.AgentSubagentMaxToolCalls != 0 {
		t.Fatalf("Worker 工具调用预算未热更新: %d", handler.cfg.AgentSubagentMaxToolCalls)
	}

	recorder = performSettingsUpdate(t, handler, `{"agent":{"subagentMaxToolCalls":-1}}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("负 Worker 预算应返回 400，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestSettingsUpdateSavesUnlimitedAgentMaxDuration(t *testing.T) {
	path := writeEnvLockTestConfig(t, "agent:\n  max_iterations: 40\n")
	handler := &SettingsHandler{
		cfg: config.Config{
			ConfigPath:              path,
			AgentMaxIterations:      40,
			AgentMaxDurationSeconds: 5400,
		},
		configPath: path,
	}
	recorder := performSettingsUpdate(t, handler, `{"agent":{"maxDurationSeconds":0}}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "max_duration_seconds: 0") {
		t.Fatalf("无限制运行时长未写入配置: %s", raw)
	}

	recorder = performSettingsUpdate(t, handler, `{"agent":{"maxDurationSeconds":-1}}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("负运行时长应返回 400，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestSettingsUpdateSavesAgentConcurrencyAndUpdatesManager(t *testing.T) {
	path := writeEnvLockTestConfig(t, "agent:\n  max_iterations: 40\n")
	manager := task.NewManagerWithLimit(5)
	handler := &SettingsHandler{
		cfg: config.Config{
			ConfigPath:                 path,
			AgentMaxIterations:         40,
			AgentMaxConcurrentSessions: 5,
		},
		configPath: path,
		tasks:      manager,
	}
	recorder := performSettingsUpdate(t, handler, `{"agent":{"maxConcurrentSessions":12}}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "max_concurrent_sessions: 12") {
		t.Fatalf("Agent 并发上限未写入配置: %s", raw)
	}
	if got := manager.MaxPerUser(); got != 12 {
		t.Fatalf("Manager 并发上限未立即更新: %d", got)
	}

	recorder = performSettingsUpdate(t, handler, `{"agent":{"maxConcurrentSessions":0}}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("非法并发上限应返回 400，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
}

func newEnvLockStorageHandler(t *testing.T, configPath string, effectiveAutoClean bool) *StorageHandler {
	t.Helper()
	service := storage.NewService(nil, config.StorageConfig{
		AutoClean:        effectiveAutoClean,
		IntervalMinutes:  60,
		ArtifactRoot:     t.TempDir(),
		ActiveGraceHours: 24,
		Categories: map[string]config.StorageCategoryConfig{
			"audit_logs": {Enabled: true, RetentionDays: 30},
		},
	}, filepath.Join(t.TempDir(), "data"))
	return &StorageHandler{service: service, configPath: configPath}
}

func TestStorageUpdateAllowsPartialSaveWithEnvLockedField(t *testing.T) {
	t.Setenv("SOPHON_STORAGE_AUTO_CLEAN", "true")
	path := writeEnvLockTestConfig(t, "storage:\n  auto_clean: false\n  categories:\n    audit_logs:\n      enabled: true\n      retention_days: 30\n")
	handler := newEnvLockStorageHandler(t, path, true)

	recorder := performStorageUpdate(t, handler, `{"autoClean":true,"categories":[{"name":"audit_logs","retentionDays":45}]}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "retention_days: 45") {
		t.Fatalf("未锁定的类别设置应保存成功: %s", raw)
	}
	if !strings.Contains(string(raw), "auto_clean: false") {
		t.Fatalf("环境变量锁定的字段不应写入配置文件: %s", raw)
	}
}

func TestStorageUpdateRejectsChangedEnvLockedField(t *testing.T) {
	t.Setenv("SOPHON_STORAGE_AUTO_CLEAN", "true")
	path := writeEnvLockTestConfig(t, "storage:\n  auto_clean: false\n  categories:\n    audit_logs:\n      enabled: true\n      retention_days: 30\n")
	handler := newEnvLockStorageHandler(t, path, true)

	recorder := performStorageUpdate(t, handler, `{"autoClean":false,"categories":[{"name":"audit_logs","retentionDays":45}]}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d: %s", recorder.Code, recorder.Body.String())
	}
	if code := responseCode(t, recorder); code != "settings_env_locked" {
		t.Fatalf("期望错误码 settings_env_locked，实际 %s", code)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !strings.Contains(string(raw), "retention_days: 30") {
		t.Fatalf("被拒绝的请求不应写入任何字段: %s", raw)
	}
}
