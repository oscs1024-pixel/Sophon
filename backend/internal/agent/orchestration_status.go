package agent

import (
	"context"
	"strings"

	"sophon/internal/execctx"
)

func (s *Service) orchestrationStatus(
	ctx context.Context,
	handle *backgroundOrchestration,
) map[string]interface{} {
	payload := map[string]interface{}{
		"orchestration": handle.snapshot(),
	}
	projectID := strings.TrimSpace(execctx.ProjectID(ctx))
	if s != nil && s.db != nil && projectID != "" {
		missionState, missionErr := s.buildMissionStateWithCompletion(
			ctx,
			projectID,
			strings.TrimSpace(execctx.UserID(ctx)),
			handle,
		)
		if missionErr != nil {
			payload["missionStateError"] = missionErr.Error()
		} else {
			payload["missionState"] = missionState
		}
		if active, err := s.db.ListProjectHypotheses(ctx, projectID, "", 200); err == nil {
			payload["activeHypotheses"] = len(active)
			payload["hypotheses"] = activeHypothesisSummary(active)
		}
		if pending, err := s.countPendingPlannerEvents(
			ctx,
			projectID,
			strings.TrimSpace(execctx.UserID(ctx)),
		); err == nil {
			payload["pendingTriggers"] = pending
		}
		if recent, err := s.db.ListProjectTestResults(ctx, projectID, 100); err == nil {
			payload["recentHypotheses"] = activeHypothesisSummary(recent)
		}
		if todos, err := s.db.ListAgentPlannerTodos(ctx, execctx.ConversationID(ctx)); err == nil {
			payload["plannerTodos"] = todos
		}
	}
	if s != nil {
		payload["workers"] = s.workerControlsSnapshot(execctx.ConversationID(ctx))
	}
	return payload
}
