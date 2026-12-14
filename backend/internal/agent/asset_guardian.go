package agent

import (
	"context"
	"log"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func (s *Service) StartAssetGuardianWorker(ctx context.Context) {
	go s.reconcileAssetRepresentativePortfolios(ctx)
	s.StartAssetHTTPTriageWorker(ctx)
}

func (s *Service) WaitForAssetGuardianWorker(ctx context.Context) error {
	return s.WaitForAssetHTTPTriageWorker(ctx)
}

func (s *Service) reconcileAssetRepresentativePortfolios(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	projectIDs, err := s.db.ListActiveProjectIDs(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("asset representative startup reconcile scan failed: %v", err)
		}
		return
	}
	for _, projectID := range projectIDs {
		if ctx.Err() != nil {
			return
		}
		ownerUserID, err := s.db.GetProjectOwnerUserID(ctx, projectID)
		if err != nil {
			log.Printf(
				"asset representative startup reconcile owner failed project=%s: %v",
				projectID,
				err,
			)
			continue
		}
		summary, err := s.db.FinalizeProjectAssetHTTPPortfolio(ctx, projectID, ownerUserID)
		if err != nil {
			log.Printf(
				"asset representative startup reconcile failed project=%s: %v",
				projectID,
				err,
			)
			continue
		}
		if summary.Duplicates > 0 {
			s.WakeProjectOrchestrations(projectID)
		}
	}
}

func (s *Service) recordAssetGuardianBatch(
	ctx context.Context,
	projectID string,
	assetCount int,
	summary database.AssetPortfolioSummary,
	reportErr error,
) {
	if s == nil || s.db == nil {
		return
	}
	eventType := "asset_guard.completed"
	status := "completed"
	message := "资产守护批量探测完成"
	result := "完成 HTTP 基础信息探测与排序"
	if reportErr != nil {
		eventType = "asset_guard.failed"
		status = "failed"
		message = "资产守护批量探测失败"
		result = strings.TrimSpace(reportErr.Error())
	}
	s.recordSystemAgentActivity(
		ctx,
		"asset-guard-"+randomID(),
		eventType,
		message,
		SystemAssetGuardID,
		SystemAssetGuardName,
		map[string]interface{}{
			"status":          status,
			"result":          truncateProjectText(result, 1000),
			"projectId":       projectID,
			"assetCount":      assetCount,
			"duplicateGroups": summary.Groups,
			"representatives": summary.Representatives,
			"duplicates":      summary.Duplicates,
			"batchLimit":      assetHTTPTriageLimit,
			"screenshotAsync": true,
			"timestamp":       time.Now().UTC(),
			"conversationId":  execctx.ConversationID(ctx),
		},
	)
}
