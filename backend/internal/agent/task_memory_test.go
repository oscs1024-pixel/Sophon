package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"sophon/internal/database"
	"sophon/internal/execctx"

	"github.com/cloudwego/eino/components/tool"
)

func TestTaskMemoryToolsPersistScopeAndRedact(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	ctx = withTaskMemoryIteration(ctx)
	updateTaskMemoryIteration(ctx, 12)
	tools := newTaskMemoryTools(service)
	planTool := findSubAgentTool(t, tools, taskPlanUpdateToolName)
	output, err := planTool.InvokableRun(ctx, `{
		"summary":"阶段计划 token=super-secret",
		"payload":{
			"objective":"完成测试",
			"currentFocus":"验证入口",
			"completed":["完成侦察"],
			"evidence":["fact:f-1"],
			"decisions":["只读验证"],
			"blockers":[],
			"nextSteps":["验证参数"]
		}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "super-secret") {
		t.Fatalf("任务记忆工具输出泄露敏感值: %s", output)
	}
	item, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"main:conv-tools",
		database.AgentTaskRecordPlan,
	)
	if err != nil {
		t.Fatal(err)
	}
	if item == nil || strings.Contains(item.Summary, "super-secret") ||
		item.TaskType != database.AgentTaskTypeMain ||
		item.AgentRole != "mainagent" ||
		item.Iteration != 12 {
		t.Fatalf("任务计划写入错误: %+v", item)
	}
	brief := service.taskMemoryBriefing(ctx, "conv-tools", "user-1")
	if !strings.Contains(brief, "当前 Agent 任务记忆") ||
		!strings.Contains(brief, "完成测试") ||
		strings.Contains(brief, "super-secret") {
		t.Fatalf("任务记忆上下文错误: %s", brief)
	}
	if err := service.ensureTaskFinalMemory(
		ctx,
		database.AgentTaskStatusCompleted,
		"任务最终完成",
	); err != nil {
		t.Fatal(err)
	}
	final, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"main:conv-tools",
		database.AgentTaskRecordFinal,
	)
	if err != nil {
		t.Fatal(err)
	}
	if final == nil || final.Status != database.AgentTaskStatusCompleted {
		t.Fatalf("自动最终总结未写入: %+v", final)
	}
}

func TestTaskCheckpointWriteAcceptsStringListFields(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	tool := findSubAgentTool(t, newTaskMemoryTools(service), taskCheckpointWriteToolName)
	output, err := tool.InvokableRun(ctx, `{
		"summary":"完成初步探测",
		"payload":{
			"objective":"测试 https://mtrust.oa.example.com:4430",
			"currentFocus":"尝试访问后端路径",
			"completed":"初步探测已完成",
			"evidence":"目标站点使用 Sagine 服务器和 RequireJS 技术栈",
			"decisions":[],
			"blockers":[],
			"nextSteps":"尝试访问后端路径"
		},
		"status":"active"
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"evidence":["目标站点使用 Sagine 服务器和 RequireJS 技术栈"]`) ||
		!strings.Contains(output, `"completed":["初步探测已完成"]`) ||
		!strings.Contains(output, `"nextSteps":["尝试访问后端路径"]`) {
		t.Fatalf("字符串列表字段未规范化为数组: %s", output)
	}
	item, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"main:conv-tools",
		database.AgentTaskRecordCheckpoint,
	)
	if err != nil || item == nil {
		t.Fatalf("读取阶段记忆失败: %+v err=%v", item, err)
	}
}

func TestTaskPlanUpdateAcceptsStatusInPayload(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	tool := findSubAgentTool(t, newTaskMemoryTools(service), taskPlanUpdateToolName)
	if _, err := tool.InvokableRun(ctx, `{
		"summary":"执行计划",
		"payload":{
			"objective":"完成目标",
			"currentFocus":"信息收集",
			"completed":[],
			"evidence":[],
			"decisions":[],
			"blockers":[],
			"nextSteps":["开始探测"],
			"status":"active"
		}
	}`); err != nil {
		t.Fatal(err)
	}
	item, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"main:conv-tools",
		database.AgentTaskRecordPlan,
	)
	if err != nil || item == nil || item.Status != database.AgentTaskStatusActive {
		t.Fatalf("payload.status 未正确写入: %+v err=%v", item, err)
	}
	if _, err := tool.InvokableRun(ctx, `{
		"summary":"状态冲突",
		"status":"blocked",
		"payload":{
			"objective":"完成目标",
			"status":"active"
		}
	}`); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("顶层与 payload 状态冲突应被拒绝: %v", err)
	}
}

func TestNormalizeTaskMemoryPayloadRejectsInvalidListType(t *testing.T) {
	_, _, err := normalizeTaskMemoryPayload(json.RawMessage(`{
		"objective":"测试",
		"evidence":42
	}`))
	if err == nil || !strings.Contains(err.Error(), "必须是字符串或字符串数组") {
		t.Fatalf("非法列表字段类型应被拒绝: %v", err)
	}
}

func TestWorkerTaskMemoryAutoPlanAndMainSummary(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-memory-1", Kind: "worker", Depth: 1,
		HypothesisID: "hypothesis-memory-1",
	})
	if err := service.ensureWorkerTaskPlan(
		workerCtx,
		"hypothesis-memory-1",
		"验证登录入口的参数注入",
	); err != nil {
		t.Fatal(err)
	}
	plan, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"worker:hypothesis-memory-1",
		database.AgentTaskRecordPlan,
	)
	if err != nil || plan == nil ||
		plan.TaskType != database.AgentTaskTypeWorker ||
		plan.AgentRole != "worker" {
		t.Fatalf("Worker 自动计划错误: %+v err=%v", plan, err)
	}
	brief := service.taskMemoryBriefing(ctx, "conv-tools", "user-1")
	if !strings.Contains(brief, "最近 Worker 任务记忆") ||
		!strings.Contains(brief, "worker:hypothesis-memory-1") {
		t.Fatalf("主 Agent 任务记忆未汇总 Worker: %s", brief)
	}
}

func TestWorkerCompletedTaskMemoryIsDeleted(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-memory-completed", Kind: "worker", Depth: 1,
		HypothesisID: "hypothesis-memory-completed",
	})
	if err := service.ensureWorkerTaskPlan(
		workerCtx,
		"hypothesis-memory-completed",
		"完成任务并写回结论",
	); err != nil {
		t.Fatal(err)
	}
	if err := service.ensureTaskFinalMemory(
		workerCtx,
		database.AgentTaskStatusCompleted,
		"任务成功完成",
	); err != nil {
		t.Fatal(err)
	}
	items, total, err := service.db.ListAgentTaskMemoryHistory(
		ctx,
		database.AgentTaskMemoryFilter{
			OwnerUserID: "user-1",
			ProjectID:   "project-tools",
			TaskKey:     "worker:hypothesis-memory-completed",
			Limit:       20,
		},
	)
	if err != nil || total != 0 || len(items) != 0 {
		t.Fatalf("Worker 成功完成后应删除任务记忆: total=%d items=%+v err=%v", total, items, err)
	}
}

func TestWorkerBlockedTaskMemoryIsRetained(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-memory-blocked", Kind: "worker", Depth: 1,
		HypothesisID: "hypothesis-memory-blocked",
	})
	if err := service.ensureWorkerTaskPlan(
		workerCtx,
		"hypothesis-memory-blocked",
		"等待恢复的任务",
	); err != nil {
		t.Fatal(err)
	}
	if err := service.ensureTaskFinalMemory(
		workerCtx,
		database.AgentTaskStatusBlocked,
		"任务暂时阻塞",
	); err != nil {
		t.Fatal(err)
	}
	final, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"worker:hypothesis-memory-blocked",
		database.AgentTaskRecordFinal,
	)
	if err != nil || final == nil || final.Status != database.AgentTaskStatusBlocked {
		t.Fatalf("Worker 阻塞任务记忆应保留: %+v err=%v", final, err)
	}
}

func TestTaskMemoryGetCanQueryWorkerScope(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-memory-scope", Kind: "worker", Depth: 1,
		HypothesisID: "hypothesis-memory-scope",
	})
	if err := service.ensureWorkerTaskPlan(
		workerCtx,
		"hypothesis-memory-scope",
		"验证匿名读取",
	); err != nil {
		t.Fatal(err)
	}
	getTool := findSubAgentTool(t, newTaskMemoryTools(service), taskMemoryGetToolName)
	output, err := getTool.InvokableRun(ctx, `{"scope":"workers","limit":10}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "worker:hypothesis-memory-scope") {
		t.Fatalf("task_memory_get 未返回 Worker 记忆: %s", output)
	}
	output, err = getTool.InvokableRun(
		ctx,
		`{"hypothesis_id":"hypothesis-memory-scope","record_type":"plan"}`,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "Worker 自动任务计划") {
		t.Fatalf("按 hypothesis 查询 Worker 计划失败: %s", output)
	}
}

func TestWorkerTaskMemoryRequiresHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-1", Kind: "worker", Depth: 1,
	})
	planTool := findSubAgentTool(t, []tool.BaseTool{service.taskMemoryWriteTool(
		taskPlanUpdateToolName,
		"计划",
		database.AgentTaskRecordPlan,
	)}, taskPlanUpdateToolName)
	_, err := planTool.InvokableRun(workerCtx, `{
		"summary":"计划",
		"payload":{"objective":"任务","currentFocus":"入口","completed":[],"evidence":[],"decisions":[],"blockers":[],"nextSteps":[]}
	}`)
	if err == nil || !strings.Contains(err.Error(), "hypothesis") {
		t.Fatalf("缺少 hypothesis 的 Worker 应拒绝写入，实际: %v", err)
	}
}

func TestTaskMemoryGetReturnsLatestRecords(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	planTool := findSubAgentTool(t, newTaskMemoryTools(service), taskPlanUpdateToolName)
	if _, err := planTool.InvokableRun(ctx, `{
		"summary":"计划",
		"payload":{"objective":"任务","currentFocus":"入口","completed":[],"evidence":[],"decisions":[],"blockers":[],"nextSteps":["下一步"]}
	}`); err != nil {
		t.Fatal(err)
	}
	getTool := findSubAgentTool(t, newTaskMemoryTools(service), taskMemoryGetToolName)
	output, err := getTool.InvokableRun(ctx, `{"record_type":"all"}`)
	if err != nil {
		t.Fatal(err)
	}
	var response map[string]interface{}
	if err := json.Unmarshal([]byte(output), &response); err != nil {
		t.Fatal(err)
	}
	if response[database.AgentTaskRecordPlan] == nil {
		t.Fatalf("task_memory_get 未返回计划: %s", output)
	}
}

func TestSanitizeTaskMemoryTextRedactsCommonSecrets(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		secret string
	}{
		{"json token", `{"token":"secret-token"}`, "secret-token"},
		{"json password", `{"password":"secret-password"}`, "secret-password"},
		{"authorization json", `{"Authorization":"Bearer secret-auth"}`, "secret-auth"},
		{"url query", `https://example.test/callback?token=secret-query&ok=1`, "secret-query"},
		{"authorization header", "Authorization: Bearer secret-header", "secret-header"},
		{"private key", "-----BEGIN PRIVATE KEY-----\nsecret-key\n-----END PRIVATE KEY-----", "secret-key"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := sanitizeTaskMemoryText(test.input)
			if strings.Contains(output, test.secret) {
				t.Fatalf("敏感值未脱敏: %s", output)
			}
			if !strings.Contains(output, "***") && !strings.Contains(output, "REDACTED") {
				t.Fatalf("输出缺少脱敏标记: %s", output)
			}
		})
	}
}

func TestPlannerTaskMemoryIsNotInjectedOrAutoWritten(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	plannerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "planner-1", Kind: "planner", Depth: 1,
	})
	plannerCtx = execctx.WithRunID(plannerCtx, "run-main")
	if brief := service.taskMemoryBriefing(plannerCtx, "conv-tools", "user-1"); brief != "" {
		t.Fatalf("Planner 不应注入任务记忆: %s", brief)
	}
	if err := service.ensureTaskFinalMemory(
		plannerCtx,
		database.AgentTaskStatusCompleted,
		"Planner 本轮完成",
	); err != nil {
		t.Fatal(err)
	}
	final, err := service.db.GetLatestAgentTaskMemory(
		plannerCtx,
		"user-1",
		"project-tools",
		"planner:conv-tools:planner-1",
		database.AgentTaskRecordFinal,
	)
	if err != nil {
		t.Fatal(err)
	}
	if final != nil {
		t.Fatalf("Planner 不应自动写入任务记忆: %+v", final)
	}
	if err := service.writeTaskMemoryGuardCheckpoint(plannerCtx, "模型迭代达到 32 轮", 32); err != nil {
		t.Fatal(err)
	}
	latest, _, err := service.db.ListLatestAgentTaskMemory(
		plannerCtx,
		database.AgentTaskMemoryFilter{
			OwnerUserID: "user-1",
			ProjectID:   "project-tools",
			TaskType:    database.AgentTaskTypePlanner,
			Limit:       20,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 0 {
		t.Fatalf("Planner 迭代守卫不应写入任务记忆: %+v", latest)
	}
}

func TestTaskMemoryGuardCheckpointIsAutomaticAndDeduplicated(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	ctx = execctx.WithRunID(ctx, "run-guard")
	if err := service.writeTaskMemoryGuardCheckpoint(ctx, "模型迭代达到 32 轮", 32); err != nil {
		t.Fatal(err)
	}
	if err := service.writeTaskMemoryGuardCheckpoint(ctx, "模型迭代达到 32 轮", 32); err != nil {
		t.Fatal(err)
	}
	plan, err := service.db.GetLatestAgentTaskMemory(
		ctx, "user-1", "project-tools", "main:conv-tools", database.AgentTaskRecordPlan,
	)
	if err != nil || plan == nil {
		t.Fatalf("自动计划未写入: item=%+v err=%v", plan, err)
	}
	checkpoint, err := service.db.GetLatestAgentTaskMemory(
		ctx, "user-1", "project-tools", "main:conv-tools", database.AgentTaskRecordCheckpoint,
	)
	if err != nil || checkpoint == nil {
		t.Fatalf("自动检查点未写入: item=%+v err=%v", checkpoint, err)
	}
	if checkpoint.Iteration != 32 || checkpoint.SourceRef != "run-guard" || checkpoint.Version != 1 {
		t.Fatalf("自动检查点字段错误: %+v", checkpoint)
	}
	if err := service.ensureTaskFinalMemory(
		ctx, database.AgentTaskStatusCompleted, "任务完成",
	); err != nil {
		t.Fatal(err)
	}
	if err := service.writeTaskMemoryGuardCheckpoint(ctx, "任务结束后触发", 40); err != nil {
		t.Fatal(err)
	}
	_, total, err := service.db.ListAgentTaskMemoryHistory(ctx, database.AgentTaskMemoryFilter{
		OwnerUserID: "user-1", ProjectID: "project-tools",
		TaskKey: "main:conv-tools", RecordType: database.AgentTaskRecordCheckpoint,
		Limit: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("同一运行同一轮检查点不应重复，且终态后不应追加，实际 %d", total)
	}
}

func TestTaskMemoryFinalWritesAfterContextCancellation(t *testing.T) {
	tests := []struct {
		name   string
		status string
	}{
		{"failed", database.AgentTaskStatusFailed},
		{"blocked", database.AgentTaskStatusBlocked},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, ctx := openProjectToolService(t, true)
			workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
				ID: "worker-" + test.name, Kind: "worker", Depth: 1,
				HypothesisID: "hypothesis-" + test.name,
			})
			canceledCtx, cancel := context.WithCancel(workerCtx)
			cancel()
			if err := service.ensureTaskFinalMemory(
				canceledCtx, test.status, "运行异常，已保留当前进度",
			); err != nil {
				t.Fatal(err)
			}
			item, err := service.db.GetLatestAgentTaskMemory(
				ctx,
				"user-1",
				"project-tools",
				"worker:hypothesis-"+test.name,
				database.AgentTaskRecordFinal,
			)
			if err != nil || item == nil || item.Status != test.status {
				t.Fatalf("取消上下文下的终态未写入: item=%+v err=%v", item, err)
			}
		})
	}
}
