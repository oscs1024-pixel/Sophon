package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/planning"
)

func TestSubmitPlanningDecisionToolDelegatesToRegistry(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-registry-tool"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "registry tool", Kind: "url", Value: "https://registry-tool.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	lease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		scope,
		"planner-tool-test",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	planningState := execctx.NewPlanningState(scope, "planner-tool-test", lease.Version)
	planningCtx := execctx.WithAssetID(ctx, assetID)
	planningCtx = execctx.WithPlanningState(planningCtx, planningState)
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionExplore,
		Reasoning:     "probe a reachable endpoint",
		CandidateDirections: []planning.CandidateDirection{
			{
				AssetID:          assetID,
				Objective:        "probe anonymous endpoint",
				WhyNow:           "the endpoint is reachable",
				ExpectedEvidence: []string{"anonymous response"},
				SuccessCondition: "data is returned",
				StopCondition:    "access is denied",
				Priority:         80,
				Required:         true,
			},
		},
	}
	brief, err := NewPlanningBriefBuilder(service).BuildBrief(planningCtx, planning.BriefRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		ProjectID: "project-tools", AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-concurrent-worker-increment", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "concurrent/worker/increment",
		Summary: "并行 Worker 写回普通事实", Body: "普通事实增量不应阻断 PlanningDecision",
		Evidence: "integration test", Confidence: 90, CreatedAt: now, UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	out, err := invokeProjectTool(t, service, planningCtx, planningDecisionToolName, map[string]interface{}{
		"planning_decision_json":       decision,
		"planning_brief_state_version": brief.Scope.StateVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	var result planning.PlanningRegistrationResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("PlanningDecision 工具输出不是 JSON: %q err=%v", out, err)
	}
	if result.Status != planning.RegistrationAccepted ||
		len(result.DirectionResults) != 1 ||
		result.DirectionResults[0].Status != planning.RegistrationAccepted {
		t.Fatalf("PlanningDecision 工具注册结果错误: %+v", result)
	}
	_, _, version := planningState.Snapshot()
	if version <= lease.Version {
		t.Fatalf("PlanningState 版本未更新: before=%d after=%d", lease.Version, version)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("PlanningDecision 工具未创建 Hypothesis: %+v err=%v", items, err)
	}
}

func TestSubmitPlanningDecisionToolExposesStructuredSchema(t *testing.T) {
	info, err := (&Service{}).submitPlanningDecisionTool().Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rawSchema, err := info.ParamsOneOf.ToJSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(rawSchema)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]interface{}
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	decision := schemaMap(t, document, "properties", "planning_decision_json")
	if decision["type"] != "object" {
		t.Fatalf("PlanningDecision 必须是结构化 object: %+v", decision)
	}
	candidate := schemaMap(t, decision, "properties", "candidate_directions", "items")
	expectedEvidence := schemaMap(t, candidate, "properties", "expected_evidence")
	if expectedEvidence["type"] != "array" {
		t.Fatalf("expected_evidence 必须是 array: %+v", expectedEvidence)
	}
	expectedEvidenceItem := schemaMap(t, expectedEvidence, "items")
	if expectedEvidenceItem["type"] != "string" {
		t.Fatalf("expected_evidence 元素必须是 string: %+v", expectedEvidenceItem)
	}
	evidenceRef := schemaMap(t, candidate, "properties", "evidence_refs", "items", "properties")
	if _, ok := evidenceRef["type"]; !ok {
		t.Fatalf("evidence_refs 缺少 type 字段: %+v", evidenceRef)
	}
	if _, ok := evidenceRef["id"]; !ok {
		t.Fatalf("evidence_refs 缺少 id 字段: %+v", evidenceRef)
	}
	goalReference := schemaMap(
		t,
		decision,
		"properties",
		"goal_assessment",
		"properties",
		"met_goals",
		"items",
		"properties",
		"evidence_refs",
		"items",
		"properties",
	)
	if _, ok := goalReference["type"]; !ok {
		t.Fatalf("met_goals.evidence_refs 缺少 type 字段: %+v", goalReference)
	}
	if _, ok := goalReference["id"]; !ok {
		t.Fatalf("met_goals.evidence_refs 缺少 id 字段: %+v", goalReference)
	}
}

func TestDecodePlanningDecisionRejectsUnknownReferenceFields(t *testing.T) {
	_, err := decodePlanningDecision(planningDecisionPayload(`{
		"disposition":"wait",
		"reasoning":"test",
		"goal_assessment":{"met_goals":[],"unmet_goals":[]},
		"candidate_directions":[],
		"closed_directions":[{
			"direction":"old",
			"reason":"closed",
			"confidence":90,
			"evidence_refs":[{"ref_type":"fact","ref_id":"fact-1"}]
		}]
	}`))
	if err == nil ||
		!strings.Contains(err.Error(), `unknown field "ref_type"`) ||
		!strings.Contains(err.Error(), planningDecisionContractHint) {
		t.Fatalf("错误证据引用字段应返回明确格式提示: %v", err)
	}
}

func TestPlanningDecisionRetryLimitUsesScopedEvidenceAndFallbackWait(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-retry-guard"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "retry guard", Kind: "url", Value: "https://retry-guard.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	factID := "fact-planning-retry-guard"
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: factID, ProjectID: "project-tools", AssetID: assetID,
		FactType: "note", Key: "note/retry-guard",
		Summary: "confirmed planning evidence", Body: "fact body",
		Evidence: "confirmed evidence", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	lease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		scope,
		"planner-retry-guard",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	planningState := execctx.NewPlanningState(scope, "planner-retry-guard", lease.Version)
	planningCtx := execctx.WithAssetID(ctx, assetID)
	planningCtx = execctx.WithPlanningState(planningCtx, planningState)
	brief, err := NewPlanningBriefBuilder(service).BuildBrief(planningCtx, planning.BriefRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		ProjectID: "project-tools", AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongAssetDecision := map[string]interface{}{
		"schema_version": 1,
		"disposition":    "explore",
		"reasoning":      "prove scope validation",
		"goal_assessment": map[string]interface{}{
			"met_goals":   []interface{}{},
			"unmet_goals": []interface{}{"goal-unmet"},
		},
		"candidate_directions": []interface{}{
			map[string]interface{}{
				"local_key":         "wrong-asset",
				"asset_id":          "asset-other-scope",
				"objective":         "wrong asset",
				"why_now":           "test",
				"expected_evidence": []interface{}{"evidence"},
				"success_condition": "success",
				"stop_condition":    "stop",
				"priority":          80,
				"required":          false,
				"auto_followup":     false,
			},
		},
	}
	for attempt := 1; attempt <= planningDecisionFailureLimit; attempt++ {
		out, invokeErr := invokeProjectTool(t, service, planningCtx, planningDecisionToolName, map[string]interface{}{
			"planning_decision_json":       wrongAssetDecision,
			"planning_brief_state_version": brief.Scope.StateVersion,
		})
		if attempt < planningDecisionFailureLimit {
			if invokeErr == nil {
				t.Fatalf("第 %d 次错误决策不应成功: %s", attempt, out)
			}
			if !strings.Contains(invokeErr.Error(), assetID) ||
				!strings.Contains(invokeErr.Error(), "fact:"+factID) {
				t.Fatalf("错误反馈缺少当前资产或可用证据: %v", invokeErr)
			}
			continue
		}
		if invokeErr != nil {
			t.Fatalf("达到重试上限后应提交 wait 回退: %v", invokeErr)
		}
		var fallback map[string]interface{}
		if err := json.Unmarshal([]byte(out), &fallback); err != nil {
			t.Fatal(err)
		}
		if fallback["retry_limit_reached"] != true {
			t.Fatalf("未返回重试熔断标记: %s", out)
		}
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("wait 回退不应创建 Hypothesis: %+v err=%v", items, err)
	}
}

func schemaMap(t *testing.T, node map[string]interface{}, path ...string) map[string]interface{} {
	t.Helper()
	current := node
	for _, key := range path {
		next, ok := current[key].(map[string]interface{})
		if !ok {
			t.Fatalf("Schema 路径 %v 缺少对象节点 %q: %+v", path, key, current)
		}
		current = next
	}
	return current
}

func TestSubmitPlanningDecisionToolRejectsStaleBriefState(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-registry-stale-tool"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "stale tool", Kind: "url", Value: "https://stale-tool.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	lease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		scope,
		"planner-tool-stale",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	planningState := execctx.NewPlanningState(scope, "planner-tool-stale", lease.Version)
	planningCtx := execctx.WithAssetID(ctx, assetID)
	planningCtx = execctx.WithPlanningState(planningCtx, planningState)
	out, err := invokeProjectTool(t, service, planningCtx, planningDecisionToolName, map[string]interface{}{
		"planning_decision_json":       `{"schema_version":1,"disposition":"stop","reasoning":"stale","candidate_directions":[]}`,
		"planning_brief_state_version": "stale-version",
	})
	if err != nil {
		t.Fatal(err)
	}
	var result planning.PlanningRegistrationResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != planning.RegistrationRejected ||
		!strings.Contains(result.Message, "planning_brief_state_changed") {
		t.Fatalf("过期 PlanningBrief 应拒绝: %+v", result)
	}
}

func TestSubmitPlanningDecisionToolRequiresPlanningState(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	out, err := invokeProjectTool(t, service, ctx, planningDecisionToolName, map[string]interface{}{
		"planning_decision_json": `{"schema_version":1,"disposition":"stop","reasoning":"no lease","candidate_directions":[]}`,
	})
	if err == nil || out != "" {
		t.Fatalf("缺少规划租约应失败: out=%q err=%v", out, err)
	}
}

func TestPlanningStateVersionConflictUsesBarrierHash(t *testing.T) {
	if conflict, _ := planningStateVersionConflict(
		"v2:barrier-a:full-old",
		"v2:barrier-a:full-new",
		planning.DispositionExplore,
	); conflict {
		t.Fatal("barrier 未变化时普通 full hash 增量不应阻断")
	}
	if conflict, _ := planningStateVersionConflict(
		"v2:barrier-a:full-old",
		"v2:barrier-a:full-new",
		planning.DispositionComplete,
	); !conflict {
		t.Fatal("complete 决策必须要求完整 hash 一致")
	}
	if conflict, _ := planningStateVersionConflict(
		"v2:barrier-old:full-old",
		"v2:barrier-new:full-new",
		planning.DispositionExplore,
	); !conflict {
		t.Fatal("barrier hash 变化必须拒绝")
	}
}
