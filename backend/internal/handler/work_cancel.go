package handler

import (
	"context"

	"sophon/internal/task"
)

type conversationJobCanceller interface {
	CancelConversationJobs(conversationID, userID string) int
}

func cancelConversationWork(
	manager *task.Manager,
	jobs conversationJobCanceller,
	conversationID string,
	userID string,
) (int, int) {
	cancelled := 0
	jobsCancelled := 0
	if manager != nil {
		cancelled = manager.CancelConversation(conversationID, userID)
	}
	if jobs != nil {
		jobsCancelled = jobs.CancelConversationJobs(conversationID, userID)
	}
	return cancelled, jobsCancelled
}

func cancelProjectAgentWork(
	ctx context.Context,
	controller projectAgentController,
	projectID string,
	userID string,
) error {
	if controller == nil {
		return nil
	}
	controller.CancelAssetHTTPTriage(projectID)
	_, err := controller.PauseProject(
		ctx,
		projectID,
		userID,
		"项目正在删除，停止 Triage、Planner 和 Worker",
	)
	return err
}
