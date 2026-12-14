package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func TestPlannerAddIntentsCreatesHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planner-direct-intent"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "planner direct intent", Kind: "url", Value: "https://planner-direct.example/",
		Status: "active", Source: database.AssetSourceManual,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	out, err := invokeProjectTool(t, service, ctx, plannerAddIntentsToolName, map[string]interface{}{
		"intents": []interface{}{
			map[string]interface{}{
				"summary":           "验证当前入口的匿名访问边界",
				"asset_id":          assetID,
				"success_criteria":  "取得可复现的匿名访问证据",
				"expected_evidence": "匿名请求响应",
				"priority":          85,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]interface{}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result["created"] != float64(1) {
		t.Fatalf("Planner 意图创建结果错误: %s", out)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("Planner 直接意图未创建 Hypothesis: %+v err=%v", items, err)
	}
}

func TestPlannerIntentOnlyWakesWorkers(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planner-no-self-wake"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "planner no self wake", Kind: "url", Value: "https://planner-no-wake.example/",
		Status: "active", Source: database.AssetSourceManual,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	handle := newBackgroundOrchestration(func() {})
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conv-tools": handle,
	}
	ctx = execctx.WithProjectID(ctx, "project-tools")
	ctx = execctx.WithAssetID(ctx, assetID)
	ctx = execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "planner-no-self-wake", Kind: "planner", Mode: subagentModeReadWrite, Depth: 1,
	})
	if _, err := invokeProjectTool(t, service, ctx, plannerAddIntentsToolName, map[string]interface{}{
		"intents": []interface{}{
			map[string]interface{}{
				"summary":  "验证当前入口的匿名响应边界",
				"asset_id": assetID,
				"priority": 85,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handle.plannerChannel():
		t.Fatal("Planner 创建 Intent 后不应自唤醒")
	default:
	}
	if _, dirty := handle.beginPlannerRound(); dirty {
		t.Fatal("Planner 创建 Intent 后 planningDirty 应保持 false")
	}
	select {
	case <-handle.workerChannel():
	default:
		t.Fatal("Planner 创建 Intent 后应唤醒 Worker")
	}
}

func TestPlannerWakeGenerationCoalesces(t *testing.T) {
	handle := newBackgroundOrchestration(func() {})
	handle.signalPlanner()
	handle.signalPlanner()
	generation, dirty := handle.beginPlannerRound()
	if !dirty {
		t.Fatal("Planner 外部唤醒必须标记 dirty")
	}
	if generation != 2 {
		t.Fatalf("Planner 唤醒 generation 错误: got=%d want=2", generation)
	}
	handle.signalPlanner()
	if !handle.planningChangedSince(generation) {
		t.Fatal("Planner 本轮开始后的外部变化必须形成一次后续唤醒")
	}
}

func TestPlannerAuditMissionEventDoesNotWakePlanner(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	handle := newBackgroundOrchestration(func() {})
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conv-tools": handle,
	}
	ctx = execctx.WithProjectID(ctx, "project-tools")
	ctx = execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "planner-audit", Kind: "planner", Mode: subagentModeReadWrite, Depth: 1,
	})
	event, err := service.recordMissionEvent(
		ctx,
		"planning.decision_committed",
		"planning_decision",
		"decision-no-wake",
		nil,
		"planning:decision-no-wake",
	)
	if err != nil {
		t.Fatal(err)
	}
	if event == nil || event.ProcessedAt.IsZero() {
		t.Fatalf("Planner 普通审计事件应直接标记已处理: %+v", event)
	}
	select {
	case <-handle.plannerChannel():
		t.Fatal("Planner 普通审计事件不应自唤醒")
	default:
	}
}

func TestExternalMissionEventStillWakesPlanner(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	handle := newBackgroundOrchestration(func() {})
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conv-tools": handle,
	}
	ctx = execctx.WithProjectID(ctx, "project-tools")
	event, err := service.recordMissionEvent(
		ctx,
		"fact.recorded",
		"fact",
		"fact-external-wake",
		nil,
		"fact:fact-external-wake",
	)
	if err != nil {
		t.Fatal(err)
	}
	if event == nil || !event.ProcessedAt.IsZero() {
		t.Fatalf("外部 MissionEvent 应保留为 Planner 待消费事件: %+v", event)
	}
	select {
	case <-handle.plannerChannel():
	default:
		t.Fatal("外部 MissionEvent 必须唤醒 Planner")
	}
}

func TestPlannerGoalEventKeepsFollowupWake(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	handle := newBackgroundOrchestration(func() {})
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conv-tools": handle,
	}
	ctx = execctx.WithProjectID(ctx, "project-tools")
	ctx = execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "planner-goal", Kind: "planner", Mode: subagentModeReadWrite, Depth: 1,
	})
	event, err := service.recordMissionEvent(
		ctx,
		"goal.proved",
		"goal",
		"goal-followup",
		nil,
		"goal:goal-followup",
	)
	if err != nil {
		t.Fatal(err)
	}
	if event == nil || !event.ProcessedAt.IsZero() {
		t.Fatalf("Goal 证明事件应保留为 Planner 后续唤醒: %+v", event)
	}
	select {
	case <-handle.plannerChannel():
	default:
		t.Fatal("Goal 证明事件必须保留 Planner 后续唤醒")
	}
}

func TestPlannerAddIntentsRejectsMultipleWebDirections(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planner-web-batch"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "planner web batch", Kind: "url", Value: "https://planner-batch.example/",
		Status: "active", Source: database.AssetSourceManual,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	ctx = execctx.WithAssetID(ctx, assetID)
	_, err := invokeProjectTool(t, service, ctx, plannerAddIntentsToolName, map[string]interface{}{
		"intents": []interface{}{
			map[string]interface{}{"summary": "方向 A"},
			map[string]interface{}{"summary": "方向 B"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "Web 资产每轮只能新增 1 条意图") {
		t.Fatalf("多个 Web 方向应被拒绝: %v", err)
	}
}

func TestPlannerActiveToolsUseDirectIntentContract(t *testing.T) {
	service := newSubAgentTestService(t)
	plannerCtx := execctx.WithSubagent(t.Context(), execctx.SubagentInfo{
		ID: "planner-direct-tools", Kind: "planner", Mode: subagentModeReadWrite, Depth: 1,
	})
	names := map[string]bool{}
	for _, item := range service.subAgentActiveTools(plannerCtx) {
		info, err := item.Info(plannerCtx)
		if err == nil && info != nil {
			names[info.Name] = true
		}
	}
	for _, name := range []string{
		plannerAddIntentsToolName,
		"project_prove_goal",
		plannerTodoUpdateToolName,
	} {
		if !names[name] {
			t.Fatalf("Planner 缺少直接工具 %s", name)
		}
	}
	for _, name := range []string{
		planningDecisionToolName,
		"project_graph_overview",
		"project_list",
		"exec",
	} {
		if names[name] {
			t.Fatalf("Planner 不应继续暴露 %s", name)
		}
	}
}
