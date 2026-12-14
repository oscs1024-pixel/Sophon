package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

type plannerTriggerSummary struct {
	Kind       string
	IntentID   string
	Detail     string
	Goals      []string
	Hints      []string
	OccurredAt time.Time
}

const plannerTriggerEventPrefix = "planner.trigger."

func (s *Service) emitAgentTrigger(
	ctx context.Context,
	kind string,
	intentID string,
	payload map[string]interface{},
	dedupeKey string,
) {
	if s == nil || s.db == nil {
		return
	}
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if conversationID == "" {
		return
	}
	if _, err := s.db.EnqueueAgentTrigger(ctx, database.AgentTrigger{
		ConversationID: conversationID,
		ProjectID:      execctx.ProjectID(ctx),
		Kind:           kind,
		IntentID:       intentID,
		Payload:        payload,
		DedupeKey:      dedupeKey,
	}); err != nil {
		logAgentTriggerError("写入兼容 Trigger 失败", err)
		return
	}
	if err := s.bridgeLegacyAgentTriggers(ctx); err != nil {
		logAgentTriggerError("桥接兼容 Trigger 到 MissionEvent 失败", err)
	}
	if handle := s.orchestrationFor(conversationID); handle != nil {
		handle.signalPlanner()
	}
}

func (s *Service) bridgeLegacyAgentTriggers(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if conversationID == "" {
		return nil
	}
	bridgeCtx := ctx
	if strings.TrimSpace(execctx.ProjectID(bridgeCtx)) == "" {
		userID := strings.TrimSpace(execctx.UserID(bridgeCtx))
		if userID != "" {
			conversation, conversationErr := s.db.GetConversation(bridgeCtx, conversationID, userID)
			if conversationErr != nil {
				return conversationErr
			}
			if conversation != nil && strings.TrimSpace(conversation.ProjectID) != "" {
				bridgeCtx = execctx.WithProjectID(bridgeCtx, conversation.ProjectID)
			}
		}
	}
	triggers, err := s.db.DrainPendingAgentTriggers(bridgeCtx, conversationID, 500)
	if err != nil {
		return err
	}
	if len(triggers) == 0 {
		return nil
	}
	ids := make([]string, 0, len(triggers))
	processedIDs := make([]string, 0, len(triggers))
	for _, trigger := range triggers {
		ids = append(ids, trigger.ID)
		event, bridgeErr := s.recordPlannerTriggerMissionEvent(bridgeCtx, trigger)
		if bridgeErr != nil {
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(bridgeCtx), 3*time.Second)
			_ = s.db.ReleaseAgentTriggers(releaseCtx, ids)
			cancel()
			return bridgeErr
		}
		if event != nil && !event.ProcessedAt.IsZero() {
			processedIDs = append(processedIDs, trigger.ID)
		}
	}
	if len(processedIDs) > 0 {
		completeCtx, cancel := context.WithTimeout(context.WithoutCancel(bridgeCtx), 3*time.Second)
		defer cancel()
		if err := s.db.CompleteAgentTriggers(completeCtx, processedIDs); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) recordPlannerTriggerMissionEvent(
	ctx context.Context,
	trigger database.AgentTrigger,
) (*database.MissionEvent, error) {
	kind, ok := database.NormalizeAgentTriggerKind(trigger.Kind)
	if !ok {
		return nil, fmt.Errorf("Trigger 类型不合法")
	}
	dedupeKey := strings.TrimSpace(trigger.DedupeKey)
	if dedupeKey == "" {
		dedupeKey = trigger.ID
	}
	projectID := strings.TrimSpace(execctx.ProjectID(ctx))
	if projectID == "" {
		projectID = strings.TrimSpace(trigger.ProjectID)
	}
	payload := map[string]interface{}{
		"conversationId": trigger.ConversationID,
		"projectId":      projectID,
		"triggerId":      trigger.ID,
		"triggerKind":    kind,
		"intentId":       trigger.IntentID,
		"dedupeKey":      trigger.DedupeKey,
		"triggerPayload": plannerTriggerPayload(trigger.Payload),
	}
	return s.recordMissionEvent(
		ctx,
		plannerTriggerEventPrefix+kind,
		"agent_trigger",
		trigger.ID,
		payload,
		"agent-trigger:"+dedupeKey,
	)
}

func plannerTriggerPayload(payload map[string]interface{}) map[string]interface{} {
	result := map[string]interface{}{}
	for _, key := range []string{"summary", "reason", "goals", "hints"} {
		value, ok := payload[key]
		if !ok || value == nil {
			continue
		}
		switch key {
		case "goals", "hints":
			if items := stringSliceValue(value); len(items) > 0 {
				if len(items) > 20 {
					items = items[:20]
				}
				for index := range items {
					items[index] = truncateProjectText(items[index], 1000)
				}
				result[key] = items
			}
		default:
			if text := strings.TrimSpace(fmt.Sprint(value)); text != "" {
				result[key] = truncateProjectText(text, 4000)
			}
		}
	}
	return result
}

func plannerTriggersFromMissionEvents(items []database.MissionEvent) []database.AgentTrigger {
	triggers := make([]database.AgentTrigger, 0)
	for _, event := range items {
		if !strings.HasPrefix(event.Kind, plannerTriggerEventPrefix) {
			continue
		}
		kind, ok := database.NormalizeAgentTriggerKind(
			stringPayloadValue(event.Payload, "triggerKind"),
		)
		if !ok {
			kind, ok = database.NormalizeAgentTriggerKind(
				strings.TrimPrefix(event.Kind, plannerTriggerEventPrefix),
			)
		}
		if !ok {
			continue
		}
		triggerPayload := map[string]interface{}{}
		if value, ok := event.Payload["triggerPayload"].(map[string]interface{}); ok {
			triggerPayload = value
		}
		trigger := database.AgentTrigger{
			ID:             stringPayloadValue(event.Payload, "triggerId"),
			ConversationID: stringPayloadValue(event.Payload, "conversationId"),
			ProjectID:      stringPayloadValue(event.Payload, "projectId"),
			Kind:           kind,
			IntentID:       stringPayloadValue(event.Payload, "intentId"),
			Payload:        triggerPayload,
			DedupeKey:      stringPayloadValue(event.Payload, "dedupeKey"),
			Status:         database.AgentTriggerProcessing,
			CreatedAt:      event.CreatedAt,
		}
		triggers = append(triggers, trigger)
	}
	return triggers
}

func plannerDomainMissionEvents(items []database.MissionEvent) []database.MissionEvent {
	filtered := make([]database.MissionEvent, 0, len(items))
	for _, event := range items {
		if strings.HasPrefix(event.Kind, plannerTriggerEventPrefix) {
			continue
		}
		filtered = append(filtered, event)
	}
	return filtered
}

func plannerTriggerIDs(items []database.AgentTrigger) []string {
	ids := make([]string, 0, len(items))
	for _, item := range items {
		if id := strings.TrimSpace(item.ID); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func stringPayloadValue(payload map[string]interface{}, key string) string {
	if payload == nil {
		return ""
	}
	value, ok := payload[key]
	if !ok || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func logAgentTriggerError(message string, err error) {
	if err == nil {
		return
	}
	log.Printf("agent trigger bridge: %s: %v", message, err)
}

func (s *Service) emitWorkerTerminalTrigger(
	ctx context.Context,
	hypothesis database.ProjectTestResult,
	executionState string,
	reason string,
) {
	kind := database.AgentTriggerDone
	if executionState == database.ProjectExecutionBlocked {
		kind = database.AgentTriggerDone
	}
	payload := map[string]interface{}{
		"executionState": executionState,
		"outcomeState":   hypothesis.OutcomeState,
		"reason":         strings.TrimSpace(reason),
		"summary":        truncateProjectText(hypothesis.Result, 1000),
	}
	dedupe := fmt.Sprintf(
		"done:%s:%s:%d:%s",
		execctx.ConversationID(ctx),
		hypothesis.ID,
		hypothesis.Attempts,
		executionState,
	)
	s.emitAgentTrigger(ctx, kind, hypothesis.ID, payload, dedupe)
}

func plannerTriggerSummaries(items []database.AgentTrigger) []plannerTriggerSummary {
	result := make([]plannerTriggerSummary, 0, len(items))
	for _, item := range items {
		summary := plannerTriggerSummary{
			Kind:       item.Kind,
			IntentID:   item.IntentID,
			OccurredAt: item.CreatedAt,
		}
		if item.Payload != nil {
			summary.Detail = strings.TrimSpace(fmt.Sprint(item.Payload["summary"]))
			summary.Goals = stringSliceValue(item.Payload["goals"])
			summary.Hints = stringSliceValue(item.Payload["hints"])
			if summary.Detail == "" {
				summary.Detail = strings.TrimSpace(fmt.Sprint(item.Payload["reason"]))
			}
		}
		result = append(result, summary)
	}
	return result
}

func renderPlannerTriggers(items []plannerTriggerSummary) string {
	if len(items) == 0 {
		return "本轮由心跳或初始调度唤醒，没有单独的 Worker 完成事件。"
	}
	var builder strings.Builder
	builder.WriteString("本轮实际触发事件：\n")
	for _, item := range items {
		builder.WriteString("- ")
		switch item.Kind {
		case database.AgentTriggerDone:
			builder.WriteString("Worker 结束")
			if item.IntentID != "" {
				builder.WriteString("，意图 " + item.IntentID)
			}
			if item.Detail != "" {
				builder.WriteString("：" + item.Detail)
			}
		case database.AgentTriggerFinding:
			builder.WriteString("Worker 产生 Finding")
			if item.IntentID != "" {
				builder.WriteString("，意图 " + item.IntentID)
			}
			if item.Detail != "" {
				builder.WriteString("：" + item.Detail)
			}
		case database.AgentTriggerHint:
			builder.WriteString("人类新增战略提示")
			if len(item.Hints) > 0 {
				builder.WriteString("：" + strings.Join(item.Hints, "；"))
			}
		case database.AgentTriggerGoal:
			builder.WriteString("人类新增目标")
			if len(item.Goals) > 0 {
				builder.WriteString("：" + strings.Join(item.Goals, "；"))
			}
		case database.AgentTriggerCancelled:
			builder.WriteString("意图被取消")
			if item.IntentID != "" {
				builder.WriteString("：" + item.IntentID)
			}
		default:
			builder.WriteString(item.Kind)
		}
		builder.WriteString("\n")
	}
	return strings.TrimSpace(builder.String())
}

func stringSliceValue(value interface{}) []string {
	switch items := value.(type) {
	case []string:
		return append([]string(nil), items...)
	case []interface{}:
		result := make([]string, 0, len(items))
		for _, item := range items {
			if text := strings.TrimSpace(fmt.Sprint(item)); text != "" {
				result = append(result, text)
			}
		}
		return result
	default:
		return nil
	}
}
