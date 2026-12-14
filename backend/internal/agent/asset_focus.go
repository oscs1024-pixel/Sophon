package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func (s *Service) releaseAssetFocusForArtifactStage(
	ctx context.Context,
	projectID string,
	conversationID string,
	userID string,
) error {
	if s == nil || s.db == nil {
		return nil
	}
	works, err := s.db.ListActiveProjectAssetWorksForConversation(
		ctx,
		projectID,
		userID,
		conversationID,
	)
	if err != nil || len(works) == 0 {
		return err
	}
	expectedOwner := coordinatedAssetLeaseOwner(ctx, conversationID)
	for _, work := range works {
		if work.LeaseOwner != "" && work.LeaseOwner != expectedOwner {
			return fmt.Errorf("资产焦点由其他运行持有，不能切换到源码/二进制阶段")
		}
	}
	released, err := s.db.ReleaseProjectAssetWorksForConversation(
		ctx,
		projectID,
		userID,
		conversationID,
		expectedOwner,
		database.AssetWorkQueued,
		"阶段切换到源码或二进制任务，释放 Web 资产焦点",
	)
	if err != nil {
		return fmt.Errorf("释放 Web 资产焦点失败: %w", err)
	}
	for _, work := range works {
		s.auditAssetWork(
			ctx,
			"asset_work.artifact_stage_release",
			work.AssetID,
			fmt.Sprintf(
				"阶段切换到源码或二进制任务，资产重新排队；会话释放 %d 个 Web 资产租约",
				released,
			),
		)
	}
	return nil
}

const (
	coordinatedPlannerHeartbeat  = time.Minute
	coordinatedTriggerDebounce   = 750 * time.Millisecond
	coordinatedWorkerRestartBase = time.Second
	coordinatedWorkerRestartMax  = 30 * time.Second
	coordinatedPlannerAttempts   = 3
	coordinatedPlannerRetryBase  = 500 * time.Millisecond
	coordinatedAssetLeaseTTL     = 30 * time.Minute
	coordinatedPlanningLeaseTTL  = 5 * time.Minute
	coordinatedPlanningRenew     = 30 * time.Second
	coordinatedPlanningLeaseWait = 2 * time.Second
	workerStreamAttempts         = 3
	workerStreamRetryBase        = time.Second
	workerExecutionMaxAttempts   = 8
)

func coordinatedWorkerLimit(configured int) int {
	if configured <= 0 {
		return 3
	}
	if configured > 16 {
		return 16
	}
	return configured
}

func (s *Service) coordinatedActiveAssetWindow() int {
	if s == nil {
		return 1
	}
	snapshot := s.configSnapshot()
	workers := coordinatedWorkerLimit(snapshot.AgentSubagentConcurrency)
	window := snapshot.AgentActiveAssetWindow
	if window <= 0 {
		window = workers
		if window > 3 {
			window = 3
		}
	}
	if window > workers {
		window = workers
	}
	if window < 1 {
		window = 1
	}
	return window
}

func orderCoordinatedAssetWorks(
	works []database.ProjectAssetWork,
	primaryAssetID string,
) []database.ProjectAssetWork {
	if len(works) < 2 {
		return append([]database.ProjectAssetWork(nil), works...)
	}
	primaryAssetID = strings.TrimSpace(primaryAssetID)
	ordered := append([]database.ProjectAssetWork(nil), works...)
	if primaryAssetID == "" {
		return ordered
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].AssetID == primaryAssetID {
			return true
		}
		if ordered[j].AssetID == primaryAssetID {
			return false
		}
		return false
	})
	return ordered
}

func coordinatedAssetLeaseOwner(ctx context.Context, conversationID string) string {
	leaseOwner := strings.TrimSpace(conversationID)
	if runID := strings.TrimSpace(execctx.RunID(ctx)); runID != "" {
		leaseOwner += ":" + runID
	}
	return leaseOwner
}

func (s *Service) pruneDeferredAssets(
	ctx context.Context,
	projectID string,
	deferredAssets map[string]bool,
) {
	if s == nil || s.db == nil || len(deferredAssets) == 0 {
		return
	}
	items, err := s.db.ListProjectAssetWork(
		ctx,
		projectID,
		strings.TrimSpace(execctx.UserID(ctx)),
	)
	if err != nil {
		log.Printf("agent orchestrator: 刷新延后资产状态失败: %v", err)
		return
	}
	for _, item := range items {
		if item.WorkState == database.AssetWorkQueued ||
			item.WorkState == database.AssetWorkReopened {
			delete(deferredAssets, item.AssetID)
		}
	}
}

func (s *Service) coordinatedAssetFocus(
	ctx context.Context,
	projectID string,
	excludedAssets map[string]bool,
) (*database.ProjectAssetWork, error) {
	projectID = strings.TrimSpace(projectID)
	ownerUserID := strings.TrimSpace(execctx.UserID(ctx))
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if projectID == "" || ownerUserID == "" || conversationID == "" {
		return nil, nil
	}
	leaseOwner := coordinatedAssetLeaseOwner(ctx, conversationID)
	active, err := s.db.ListActiveProjectAssetWorksForConversation(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
	)
	if err != nil {
		return nil, err
	}
	handle := s.orchestrationFor(conversationID)
	primaryAssetID := ""
	if handle != nil {
		primaryAssetID = handle.primaryAsset()
	}
	if primaryAssetID == "" && len(active) > 0 {
		primaryAssetID = active[0].AssetID
		if handle != nil {
			handle.setPrimaryAsset(primaryAssetID)
		}
	}
	active = orderCoordinatedAssetWorks(active, primaryAssetID)
	usable := make([]database.ProjectAssetWork, 0, len(active))
	for _, item := range active {
		if item.LeaseOwner != leaseOwner {
			if item.LeaseConversationID != conversationID {
				continue
			}
			if adoptErr := s.db.AdoptProjectAssetWorkLease(
				ctx,
				projectID,
				ownerUserID,
				item.AssetID,
				conversationID,
				item.LeaseOwner,
				leaseOwner,
				coordinatedAssetLeaseTTL,
			); adoptErr != nil {
				if !errors.Is(adoptErr, database.ErrAssetLeaseLost) {
					return nil, adoptErr
				}
				continue
			}
			item.LeaseOwner = leaseOwner
		}
		if err := s.db.RenewProjectAssetWorkLease(
			ctx,
			projectID,
			ownerUserID,
			item.AssetID,
			conversationID,
			item.LeaseOwner,
			coordinatedAssetLeaseTTL,
		); err == nil {
			usable = append(usable, item)
		} else if !errors.Is(err, database.ErrAssetLeaseLost) {
			return nil, err
		}
	}
	usable = orderCoordinatedAssetWorks(usable, primaryAssetID)
	if len(usable) > 0 && primaryAssetID == "" {
		primaryAssetID = usable[0].AssetID
		if handle != nil {
			handle.setPrimaryAsset(primaryAssetID)
		}
	}
	primaryExists := false
	for _, item := range usable {
		if item.AssetID == primaryAssetID {
			primaryExists = true
			break
		}
	}
	if !primaryExists {
		stalePrimaryAssetID := primaryAssetID
		primaryAssetID = ""
		if handle != nil {
			handle.clearPrimaryAsset(stalePrimaryAssetID)
		}
		if len(usable) > 0 {
			primaryAssetID = usable[0].AssetID
			if handle != nil {
				handle.setPrimaryAsset(primaryAssetID)
			}
		}
	}
	excludedIDs := make([]string, 0, len(excludedAssets))
	for assetID := range excludedAssets {
		if strings.TrimSpace(assetID) != "" {
			excludedIDs = append(excludedIDs, assetID)
		}
	}
	sort.Strings(excludedIDs)
	claimNext := func() (*database.ProjectAssetWork, error) {
		claimed, claimErr := s.scheduler().ClaimAssetFocus(
			ctx,
			projectID,
			ownerUserID,
			conversationID,
			leaseOwner,
			excludedIDs,
			coordinatedAssetLeaseTTL,
			s.coordinatedActiveAssetWindow(),
		)
		if claimErr != nil || claimed == nil {
			return claimed, claimErr
		}
		if handle != nil && handle.primaryAsset() == "" {
			handle.setPrimaryAsset(claimed.AssetID)
		}
		if _, resumeErr := s.db.ResumePriorityPausedProjectHypothesesForAsset(
			ctx,
			projectID,
			conversationID,
			claimed.AssetID,
		); resumeErr != nil {
			return nil, resumeErr
		}
		s.auditAssetWork(
			ctx,
			"asset_work.claim",
			claimed.AssetID,
			"Planner 领取资产焦点",
		)
		return claimed, nil
	}
	for _, item := range usable {
		if excludedAssets[item.AssetID] {
			continue
		}
		total, totalErr := s.db.CountProjectHypothesesForConversationAsset(
			ctx,
			projectID,
			conversationID,
			item.AssetID,
		)
		if totalErr != nil {
			return nil, totalErr
		}
		if total == 0 {
			return &item, nil
		}
	}
	if len(usable) < s.coordinatedActiveAssetWindow() {
		claimed, claimErr := claimNext()
		if claimErr != nil {
			return nil, claimErr
		}
		if claimed != nil {
			return claimed, nil
		}
	}
	for _, item := range usable {
		if excludedAssets[item.AssetID] {
			continue
		}
		open, countErr := s.db.CountOpenProjectHypothesesForConversationAsset(
			ctx,
			projectID,
			conversationID,
			item.AssetID,
		)
		if countErr != nil {
			return nil, countErr
		}
		if open > 0 {
			if _, resumeErr := s.db.ResumePriorityPausedProjectHypothesesForAsset(
				ctx,
				projectID,
				conversationID,
				item.AssetID,
			); resumeErr != nil {
				return nil, resumeErr
			}
			return &item, nil
		}
		active, activeErr := s.db.CountRunnableProjectHypothesesForConversationAsset(
			ctx,
			projectID,
			conversationID,
			item.AssetID,
		)
		if activeErr != nil {
			return nil, activeErr
		}
		if active == 0 {
			return &item, nil
		}
	}
	claimed, claimErr := claimNext()
	if claimErr != nil {
		return nil, claimErr
	}
	if claimed != nil {
		return claimed, nil
	}
	for _, item := range usable {
		if item.AssetID == primaryAssetID {
			return &item, nil
		}
	}
	return nil, nil
}

func (s *Service) auditAssetWork(
	ctx context.Context,
	action string,
	assetID string,
	detail string,
) {
	if s == nil || s.db == nil || strings.TrimSpace(assetID) == "" {
		return
	}
	userID := strings.TrimSpace(execctx.UserID(ctx))
	if userID == "" {
		return
	}
	username := userID
	if user, err := s.db.GetUserByID(ctx, userID); err == nil && user != nil {
		username = user.Username
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = s.db.AddAuditLog(auditCtx, database.AuditLog{
		UserID:       userID,
		Username:     username,
		Action:       action,
		ResourceType: "project_asset_work",
		ResourceID:   assetID,
		Result:       "success",
		Detail:       detail,
	})
}

func (s *Service) releaseAssetAfterRound(
	ctx context.Context,
	projectID string,
	userID string,
	assetID string,
	conversationID string,
	leaseOwner string,
	cause string,
	fallbackReason string,
) (string, error) {
	releaseState := database.AssetWorkBlocked
	releaseReason := strings.TrimSpace(fallbackReason)
	auditAction := "asset_work.blocked"
	candidate, autoResume, err := s.db.ProjectAssetAutoResumeCandidate(
		ctx,
		projectID,
		assetID,
	)
	if err != nil {
		return "", fmt.Errorf("检查资产自动唤醒条件失败: %w", err)
	}
	if autoResume {
		releaseState = database.AssetWorkNeedsFollowup
		releaseReason = strings.TrimSpace(
			releaseReason + "；存在明确后续攻击路径：" +
				truncateProjectText(candidate.Dimension, 180),
		)
		auditAction = "asset_work.needs_followup"
	}
	if strings.TrimSpace(cause) == "budget_exhausted" {
		auditAction = "asset_work.budget_exhausted"
	}
	if err := s.db.ReleaseProjectAssetWork(
		ctx,
		projectID,
		userID,
		assetID,
		conversationID,
		leaseOwner,
		releaseState,
		releaseReason,
	); err != nil {
		return "", err
	}
	s.auditAssetWork(
		ctx,
		auditAction,
		assetID,
		fmt.Sprintf(
			"state=%s cause=%s candidate=%s source=%s/%s reason=%s",
			releaseState,
			strings.TrimSpace(cause),
			candidate.HypothesisID,
			candidate.SourceKind,
			candidate.SourceNodeID,
			releaseReason,
		),
	)
	return releaseReason, nil
}

func coordinatedAssetFocusTask(focus database.ProjectAssetWork) string {
	var builder strings.Builder
	builder.WriteString("\n\n【当前资产工作焦点】\n")
	builder.WriteString("- asset_id：")
	builder.WriteString(focus.AssetID)
	builder.WriteString("\n- 类型：")
	builder.WriteString(focus.AssetKind)
	builder.WriteString("\n- 值：")
	builder.WriteString(focus.AssetValue)
	builder.WriteString("\n- 优先级：")
	builder.WriteString(fmt.Sprint(focus.Priority))
	builder.WriteString("\n")
	builder.WriteString("- 本轮只规划该资产的未覆盖方向；新发现的其他资产写入资产队列，不直接切换。\n")
	builder.WriteString("- 当前资产被阻塞、需要用户输入或已完成时，才允许释放焦点。\n")
	return builder.String()
}

func assetTriageBatchKey(assets []database.Asset) string {
	ids := make([]string, 0, len(assets))
	for _, asset := range assets {
		ids = append(ids, asset.ID)
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

func (s *Service) runAssetHTTPTriageBatch(
	ctx context.Context,
	projectID string,
	assets []database.Asset,
) error {
	if len(assets) == 0 {
		return nil
	}
	if !s.reserveAssetHTTPTriage(projectID) {
		return nil
	}
	defer s.releaseAssetHTTPTriage(projectID)
	userID := strings.TrimSpace(execctx.UserID(ctx))
	if userID == "" && len(assets) > 0 {
		userID = strings.TrimSpace(assets[0].OwnerUserID)
	}
	if userID == "" {
		return fmt.Errorf("HTTP Triage 缺少用户上下文")
	}
	_, err := s.probeHTTPAssets(ctx, projectID, userID, assets, true)
	summary, portfolioErr := s.db.FinalizeProjectAssetHTTPPortfolio(ctx, projectID, userID)
	if err == nil && portfolioErr != nil {
		err = portfolioErr
	}
	s.recordAssetGuardianBatch(ctx, projectID, len(assets), summary, err)
	if portfolioErr == nil {
		s.notifyPlannerForReadyAssets(ctx, projectID, userID)
	}
	s.signalAssetScreenshot()
	return err
}
