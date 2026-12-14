package agent

import (
	"strings"
	"testing"

	"sophon/internal/database"
)

func TestReportFindingEnqueuesPlannerTrigger(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	service.orchestrations = map[string]*backgroundOrchestration{
		"conv-tools": newBackgroundOrchestration(func() {}),
	}
	if _, err := invokeProjectTool(
		t,
		service,
		ctx,
		"project_report_finding",
		standardFindingArgs(map[string]interface{}{
			"target": "https://example.test/item",
		}),
	); err != nil {
		t.Fatalf("上报漏洞失败: %v", err)
	}
	pending, err := service.db.CountPendingAgentTriggers(ctx, "conv-tools")
	if err != nil {
		t.Fatalf("读取 Trigger 失败: %v", err)
	}
	if pending == 0 {
		t.Fatal("Finding 写回后应产生 Planner Trigger")
	}
	mission, err := service.db.GetMissionForProject(ctx, "project-tools", "user-1")
	if err != nil || mission == nil {
		t.Fatalf("读取 Mission 失败: mission=%+v err=%v", mission, err)
	}
	events, err := service.db.ListPendingMissionEvents(ctx, mission.ID, 10)
	if err != nil {
		t.Fatalf("读取 Pending MissionEvent 失败: %v", err)
	}
	triggers := plannerTriggersFromMissionEvents(events)
	if len(triggers) != 1 || triggers[0].Kind != database.AgentTriggerFinding {
		t.Fatalf("Finding Trigger 未桥接到 MissionEvent: %+v", triggers)
	}
}

func TestPlannerTriggerBridgeDeduplicatesAndAcknowledgesBothStores(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	service.orchestrations = map[string]*backgroundOrchestration{
		"conv-tools": newBackgroundOrchestration(func() {}),
	}
	for range 2 {
		service.emitAgentTrigger(
			ctx,
			database.AgentTriggerHint,
			"",
			map[string]interface{}{"summary": "只保留一个提示"},
			"bridge-dedupe",
		)
	}
	mission, err := service.db.GetMissionForProject(ctx, "project-tools", "user-1")
	if err != nil || mission == nil {
		t.Fatalf("读取 Mission 失败: mission=%+v err=%v", mission, err)
	}
	events, err := service.db.ListPendingMissionEvents(ctx, mission.ID, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("桥接事件未正确去重: events=%+v err=%v", events, err)
	}
	triggers := plannerTriggersFromMissionEvents(events)
	if len(triggers) != 1 {
		t.Fatalf("MissionEvent 未恢复 Trigger: %+v", triggers)
	}
	if pending, countErr := service.db.CountPendingAgentTriggers(ctx, "conv-tools"); countErr != nil || pending != 1 {
		t.Fatalf("确认前兼容 Trigger 状态错误: pending=%d err=%v", pending, countErr)
	}
	if err := service.acknowledgeMissionEvents(
		ctx,
		mission.ID,
		events[len(events)-1].Sequence,
		plannerTriggerIDs(triggers)...,
	); err != nil {
		t.Fatalf("确认 MissionEvent 失败: %v", err)
	}
	if pending, countErr := service.db.CountPendingAgentTriggers(ctx, "conv-tools"); countErr != nil || pending != 0 {
		t.Fatalf("确认后兼容 Trigger 未消费: pending=%d err=%v", pending, countErr)
	}
	if pending, countErr := service.db.CountPendingMissionEvents(ctx, mission.ID); countErr != nil || pending != 0 {
		t.Fatalf("确认后 MissionEvent 未消费: pending=%d err=%v", pending, countErr)
	}
}

func TestPlannerTriggerPayloadKeepsOnlyBoundedPlannerFields(t *testing.T) {
	payload := plannerTriggerPayload(map[string]interface{}{
		"summary": strings.Repeat("A", 8000),
		"goals":   []string{"目标一"},
		"large":   strings.Repeat("B", 70000),
	})
	if summary, _ := payload["summary"].(string); len(summary) > 4003 {
		t.Fatalf("Trigger summary 未按上限裁剪: len=%d", len(summary))
	}
	if _, ok := payload["large"]; ok {
		t.Fatal("Planner 未使用的超大字段不应进入 MissionEvent")
	}
	if goals := stringSliceValue(payload["goals"]); len(goals) != 1 || goals[0] != "目标一" {
		t.Fatalf("Trigger goals 丢失: %+v", payload["goals"])
	}
}

func TestRenderPlannerTriggersIncludesConcreteChange(t *testing.T) {
	text := renderPlannerTriggers([]plannerTriggerSummary{
		{
			Kind:     database.AgentTriggerFinding,
			IntentID: "intent-1",
			Detail:   "confirmed RCE",
		},
		{
			Kind:  database.AgentTriggerHint,
			Hints: []string{"focus on upload"},
		},
	})
	for _, expected := range []string{"Worker 产生 Finding", "intent-1", "confirmed RCE", "focus on upload"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("Trigger 渲染缺少 %q: %s", expected, text)
		}
	}
}
