package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"strings"
	"sync"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func coordinatedWorkerRestartDelay(attempt int) time.Duration {
	if attempt <= 1 {
		return coordinatedWorkerRestartBase
	}
	delay := coordinatedWorkerRestartBase * time.Duration(attempt)
	if delay > coordinatedWorkerRestartMax {
		return coordinatedWorkerRestartMax
	}
	return delay
}

func runCoordinatedWorkerSlot(
	ctx context.Context,
	handle *backgroundOrchestration,
	restartDelay func(int) time.Duration,
	run func(context.Context),
) {
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return
		}
		run(ctx)
		if ctx.Err() != nil || (handle != nil && handle.isDraining()) {
			return
		}
		delay := coordinatedWorkerRestartBase
		if restartDelay != nil {
			delay = restartDelay(attempt)
		}
		if delay < 0 {
			delay = 0
		}
		log.Printf("agent orchestrator: Worker 槽位意外退出，%s 后自动补位", delay)
		if handle != nil {
			handle.signalPlanner()
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func workerRetryDelay(attempt int) time.Duration {
	if attempt <= 0 {
		attempt = 1
	}
	delay := workerStreamRetryBase * time.Duration(attempt)
	jitter := delay / 2
	if jitter > 0 {
		delay += time.Duration(rand.Int63n(int64(jitter) + 1))
	}
	return delay
}

func workerPreservedRetryReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if strings.HasPrefix(reason, database.ProjectHypothesisServiceRestartPrefix) ||
		strings.HasPrefix(reason, database.ProjectHypothesisTransientRetryPrefix) ||
		strings.Contains(reason, "服务重启导致 Worker 中断") {
		return truncateProjectText(reason, 1000)
	}
	return ""
}

func workerRetryReason(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	category := "瞬时执行错误"
	switch {
	case strings.Contains(message, "failed to receive stream chunk"),
		strings.Contains(message, "client.timeout"),
		strings.Contains(message, "while reading body"),
		strings.Contains(message, "unexpected eof"),
		strings.Contains(message, "unexpected end of json input"):
		category = "上游流传输中断"
	case strings.Contains(message, "status code: 429"),
		strings.Contains(message, "rate limit"):
		category = "上游限流"
	case strings.Contains(message, "status code: 500"),
		strings.Contains(message, "status code: 502"),
		strings.Contains(message, "status code: 503"),
		strings.Contains(message, "status code: 504"),
		strings.Contains(message, "bad gateway"),
		strings.Contains(message, "temporarily unavailable"),
		strings.Contains(message, "internal server error"):
		category = "上游网关异常"
	case strings.Contains(message, "connection reset by peer"):
		category = "网络连接中断"
	}
	return category + "：" + truncateProjectText(err.Error(), 1000)
}

func shouldRequeueWorkerFailure(
	hypothesis database.ProjectTestResult,
	runErr error,
) bool {
	return hypothesis.Attempts < workerExecutionMaxAttempts &&
		streamErrorRetryable(runErr)
}

func (s *Service) runCoordinatedWorkerLoop(
	ctx context.Context,
	projectID string,
	name string,
	handle *backgroundOrchestration,
	reportError func(error),
) {
	projectID = strings.TrimSpace(projectID)
	runner := s.subagents
	if runner == nil {
		runner = newSubAgentRunner(s)
	}
	idle := time.NewTicker(500 * time.Millisecond)
	defer idle.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		if handle != nil && handle.isDraining() {
			return
		}
		conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
		ownerUserID := strings.TrimSpace(execctx.UserID(ctx))
		leaseOwner := coordinatedAssetLeaseOwner(ctx, conversationID)
		activeAssets, err := s.db.ListActiveProjectAssetWorksForConversation(
			ctx,
			projectID,
			ownerUserID,
			conversationID,
		)
		if err != nil {
			if ctx.Err() == nil {
				reportError(err)
			}
			return
		}
		primaryAssetID := ""
		if handle != nil {
			primaryAssetID = handle.primaryAsset()
		}
		if primaryAssetID == "" && len(activeAssets) > 0 {
			primaryAssetID = activeAssets[0].AssetID
			if handle != nil {
				handle.setPrimaryAsset(primaryAssetID)
			}
		}
		activeAssets = orderCoordinatedAssetWorks(activeAssets, primaryAssetID)
		var assetFocus *database.ProjectAssetWork
		var hypothesis *database.ProjectTestResult
		if projectArtifactWorkOnly(ctx) {
			hypothesis, err = s.scheduler().ClaimNonWebHypothesis(
				ctx,
				projectID,
				conversationID,
			)
		} else {
			for index := range activeAssets {
				item := &activeAssets[index]
				if item.LeaseOwner != leaseOwner {
					continue
				}
				hypothesis, err = s.scheduler().ClaimHypothesis(
					ctx,
					projectID,
					ownerUserID,
					conversationID,
					item.LeaseOwner,
					item.AssetID,
					coordinatedAssetLeaseTTL,
				)
				if errors.Is(err, database.ErrAssetLeaseLost) {
					if handle != nil {
						handle.clearPrimaryAsset(item.AssetID)
						handle.signalPlanner()
					}
					err = nil
					continue
				}
				if err != nil || hypothesis == nil {
					continue
				}
				assetFocus = item
				break
			}
		}
		if err == nil && hypothesis == nil {
			hypothesis, err = s.scheduler().ClaimNonWebHypothesis(
				ctx,
				projectID,
				conversationID,
			)
		}
		if err == nil && hypothesis == nil && !projectArtifactWorkOnly(ctx) {
			needsPlanning := false
			for _, item := range activeAssets {
				active, countErr := s.db.CountRunnableProjectHypothesesForConversationAsset(
					ctx,
					projectID,
					conversationID,
					item.AssetID,
				)
				if countErr != nil {
					err = countErr
					break
				}
				if active == 0 {
					needsPlanning = true
					break
				}
			}
			if err == nil {
				var claimed *database.ProjectAssetWork
				claimed, err = s.scheduler().ClaimAssetFocus(
					ctx,
					projectID,
					ownerUserID,
					conversationID,
					leaseOwner,
					nil,
					coordinatedAssetLeaseTTL,
					s.coordinatedActiveAssetWindow(),
				)
				if err == nil && claimed != nil {
					if handle != nil && handle.primaryAsset() == "" {
						handle.setPrimaryAsset(claimed.AssetID)
					}
					handle.signalPlanner()
				}
				if claimed == nil && needsPlanning {
					handle.signalPlanner()
				}
			}
		}
		if err != nil {
			if errors.Is(err, database.ErrAssetLeaseLost) {
				handle.signalPlanner()
				select {
				case <-ctx.Done():
					return
				case <-handle.workerChannel():
				case <-idle.C:
				}
				continue
			}
			if ctx.Err() == nil {
				reportError(err)
			}
			return
		}
		if hypothesis == nil {
			select {
			case <-ctx.Done():
				return
			case <-handle.drainChannel():
				return
			case <-handle.workerChannel():
			case <-idle.C:
			}
			continue
		}
		if err := s.ensureWorkProfileForIntent(
			ctx,
			ownerUserID,
			projectID,
			hypothesis,
		); err != nil {
			reportError(err)
			return
		}
		if _, err := s.db.UpsertProjectTestResult(ctx, *hypothesis); err != nil {
			reportError(fmt.Errorf("持久化 Worker Work Profile 失败: %w", err))
			return
		}
		focus := normalizeWorkerFocus(hypothesis.Dimension)
		agentName := name
		if focus != "" {
			agentName = focus
		}
		workerCtx, workerCancel := context.WithCancelCause(ctx)
		control := s.registerWorkerControl(conversationID, hypothesis.ID, func() {
			workerCancel(errWorkerStopped)
		}, workerCancel)
		control.bindAsset(projectID, hypothesis.AssetID)
		workerCtx = withWorkerControl(workerCtx, control)
		profile := s.resolveWorkProfileForHypothesis(*hypothesis)
		workerCtx = workProfileContext(
			workerCtx,
			profile,
		)
		releaseResource, err := s.scheduler().AcquireResource(workerCtx, profile.ResourceClass)
		if err != nil {
			reportError(err)
			return
		}
		if strings.TrimSpace(hypothesis.AssetID) != "" {
			workerCtx = execctx.WithAssetID(workerCtx, hypothesis.AssetID)
		}
		prompt := s.hypothesisWorkerPrompt(workerCtx, *hypothesis, true)
		workerPrompt := prompt
		recoveryReason := workerPreservedRetryReason(hypothesis.StateReason)
		retryReason := ""
		heartbeatStop := func() {}
		if assetFocus != nil {
			heartbeatStop = s.startAssetLeaseHeartbeat(
				workerCtx,
				projectID,
				ownerUserID,
				assetFocus.AssetID,
				conversationID,
				assetFocus.LeaseOwner,
				workerCancel,
			)
		}
		var runErr error
		finalText := ""
		for attempt := 1; attempt <= workerStreamAttempts; attempt++ {
			if attempt > 1 {
				if err := s.db.IncrementProjectHypothesisExecutionAttempt(
					ctx,
					hypothesis.ID,
				); err != nil {
					runErr = err
					break
				}
			}
			attemptCtx := withWorkerExecutionRetry(
				workerCtx,
				hypothesis.Attempts+attempt-1,
				workerExecutionMaxAttempts,
				attempt,
				workerStreamAttempts,
				retryReason,
				recoveryReason,
			)
			finalText, runErr = runner.runWithOptions(
				attemptCtx,
				workerPrompt,
				subagentModeExecute,
				"",
				"worker",
				agentName,
				hypothesis.IntentID,
				hypothesis.ID,
				focus,
				nil,
			)
			if runErr == nil || workerCtx.Err() != nil || control.isStopped() ||
				!s.streamErrorRetryableForRole("worker", runErr) {
				break
			}
			if current, currentErr := s.db.GetProjectTestResultByID(ctx, projectID, hypothesis.ID); currentErr == nil &&
				current != nil && database.IsProjectTestResultTerminal(current.Status) {
				runErr = nil
				break
			}
			if attempt >= workerStreamAttempts {
				break
			}
			retryReason = workerRetryReason(runErr)
			delay := workerRetryDelay(attempt)
			log.Printf(
				"agent orchestrator: Worker %s 第 %d 次遇到瞬时流错误，%s 后续跑同一意图: %v",
				hypothesis.ID,
				attempt,
				delay,
				runErr,
			)
			timer := time.NewTimer(delay)
			select {
			case <-workerCtx.Done():
				timer.Stop()
				runErr = workerCtx.Err()
				attempt = workerStreamAttempts
			case <-timer.C:
				workerPrompt = prompt +
					"\n\n【上游流传输中断续跑】上一次执行因模型流响应截断而中断。" +
					"请先读取当前假设、已写回事实和证据，只继续未完成部分；不要重复已成功执行的长命令，优先增量写回。"
			}
		}
		releaseResource()
		heartbeatStop()
		workerCancel(nil)
		s.unregisterWorkerControl(conversationID, hypothesis.ID, control)
		current, currentErr := s.db.GetProjectTestResultByID(ctx, projectID, hypothesis.ID)
		requeued := false
		if currentErr == nil && current != nil {
			current.LastWorkerSessionID = database.AgentSessionID(
				conversationID,
				database.AgentRoleWorker,
				"",
				hypothesis.ID,
			)
			if database.IsProjectTestResultTerminal(current.Status) {
				current.UpdatedAt = time.Now().UTC()
				_, _ = s.db.UpsertProjectTestResult(ctx, *current)
			}
			state := current.ExecutionState
			reason := current.StateReason
			leaseCause := context.Cause(workerCtx)
			if errors.Is(leaseCause, database.ErrAssetLeaseLost) {
				if err := s.requeueCoordinatedHypothesis(ctx, *current, leaseCause); err == nil {
					requeued = true
				}
			} else if control.isStopped() {
				stopReason, stopMessage := control.stopDetails()
				if strings.TrimSpace(stopReason) == "" {
					stopReason = "user_stopped"
				}
				if strings.TrimSpace(stopMessage) == "" {
					stopMessage = "用户停止 Worker"
				}
				s.markCoordinatedHypothesisState(
					ctx,
					*current,
					database.ProjectExecutionStopped,
					database.ProjectOutcomeUnknown,
					stopReason,
					stopMessage,
					"",
				)
			} else if control.isPaused() {
				// Pause/stop owns the state transition before cancelling the task context.
			} else if ctx.Err() != nil {
				writeCtx, cancelWrite := context.WithTimeout(
					context.WithoutCancel(ctx),
					5*time.Second,
				)
				cancelCause := context.Cause(ctx)
				if cancelCause == nil {
					cancelCause = ctx.Err()
				}
				if err := s.requeueCoordinatedHypothesis(writeCtx, *current, cancelCause); err == nil {
					requeued = true
				}
				_, _ = s.db.PauseRunningAgentOrchestrationWithKind(
					writeCtx,
					conversationID,
					"编排上下文意外取消，已保留任务并等待自动恢复",
					database.AgentOrchestrationPauseTransientCanceled,
				)
				if handle := s.orchestrationFor(conversationID); handle != nil {
					handle.setStatusLocal(
						database.AgentOrchestrationPaused,
						errors.New("编排上下文意外取消，等待自动恢复"),
					)
				}
				cancelWrite()
			} else if errors.Is(runErr, errRunTokenBudgetExhausted) {
				result := strings.TrimSpace(finalText)
				if result == "" {
					result = "Worker Token 预算耗尽，已完成强制总结并保留当前进展。"
				}
				s.markCoordinatedHypothesisState(
					ctx,
					*current,
					database.ProjectExecutionExhausted,
					database.ProjectOutcomeUnknown,
					"worker_token_budget_exhausted",
					result,
					"",
				)
			} else if errors.Is(runErr, errSubagentTimeBudgetExhausted) {
				result := strings.TrimSpace(finalText)
				if result == "" {
					result = "Worker 运行时间预算耗尽，已完成强制总结并保留当前进展。"
				}
				s.markCoordinatedHypothesisState(
					ctx,
					*current,
					database.ProjectExecutionExhausted,
					database.ProjectOutcomeUnknown,
					"worker_time_budget_exhausted",
					result,
					"",
				)
			} else if errors.Is(runErr, errSubagentModelTimeout) {
				if current.Attempts < workerExecutionMaxAttempts {
					if err := s.requeueCoordinatedHypothesis(ctx, *current, runErr); err == nil {
						requeued = true
					}
				}
				if !requeued {
					s.markCoordinatedHypothesisBlocked(ctx, *current, runErr)
				}
				reportError(fmt.Errorf("Worker 上游模型请求超时: %w", runErr))
			} else if errors.Is(runErr, errSubagentMaxIterationsReached) {
				result := strings.TrimSpace(finalText)
				if result == "" {
					result = "Worker 达到单次执行最大迭代轮数，已保留进展并释放为 exhausted"
				}
				s.markCoordinatedHypothesisState(
					ctx,
					*current,
					database.ProjectExecutionExhausted,
					database.ProjectOutcomeUnknown,
					"worker_max_iterations_reached",
					result,
					"",
				)
			} else if runErr != nil {
				if isGlobalLLMError(runErr) {
					if err := s.requeueCoordinatedHypothesisAfterModelFailure(ctx, *current, runErr); err == nil {
						requeued = true
					} else {
						s.markCoordinatedHypothesisBlocked(
							ctx,
							*current,
							fmt.Errorf("模型不可用且重排失败: %w", err),
						)
					}
					reportError(fmt.Errorf(
						"Worker 模型不可用: %w",
						s.observeLLMErrorForRole("worker", runErr),
					))
					return
				}
				if shouldRequeueWorkerFailure(*current, runErr) {
					if err := s.requeueCoordinatedHypothesis(ctx, *current, runErr); err == nil {
						requeued = true
					}
				}
				if !requeued {
					s.markCoordinatedHypothesisBlocked(ctx, *current, runErr)
				}
			} else if !database.IsProjectTestResultTerminal(current.Status) {
				s.markCoordinatedHypothesisState(
					ctx,
					*current,
					database.ProjectExecutionExhausted,
					database.ProjectOutcomeUnknown,
					"worker_ended_without_terminal_writeback",
					"Worker 已结束但未写回终态",
					"",
				)
			}
			if updated, err := s.db.GetProjectTestResultByID(ctx, projectID, hypothesis.ID); err == nil && updated != nil {
				state = updated.ExecutionState
				reason = updated.StateReason
				s.syncIntentNodeFromHypothesis(
					ctx,
					projectID,
					updated.IntentID,
					updated.ExecutionState,
					updated.StateReason,
				)
				if !requeued {
					s.emitStrategicPlanningForMappingOutcome(ctx, *updated)
					if _, eventErr := s.recordMissionEvent(
						ctx,
						"work.outcome_recorded",
						"hypothesis",
						updated.ID,
						map[string]interface{}{
							"hypothesisId":   updated.ID,
							"intentId":       updated.IntentID,
							"assetId":        updated.AssetID,
							"status":         updated.Status,
							"executionState": updated.ExecutionState,
							"outcomeState":   updated.OutcomeState,
							"stateReason":    truncateProjectText(updated.StateReason, 1000),
							"evidenceRefs":   updated.EvidenceRefs,
						},
						fmt.Sprintf(
							"work.outcome:%s:%d:%s:%s",
							updated.ID,
							updated.Attempts,
							updated.ExecutionState,
							updated.OutcomeState,
						),
					); eventErr != nil {
						log.Printf("agent: Worker Outcome MissionEvent 写入失败 hypothesis=%s: %v", updated.ID, eventErr)
					}
					s.enqueueWorkerProactiveUpdate(ctx, *updated, state, reason)
					s.emitWorkerTerminalTrigger(ctx, *updated, state, reason)
				}
			}
		} else if currentErr != nil && ctx.Err() == nil {
			reportError(currentErr)
		}
		if requeued {
			handle.signalWorkers()
		} else {
			handle.signalPlanner()
		}
	}
}

func (s *Service) emitStrategicPlanningForMappingOutcome(
	ctx context.Context,
	item database.ProjectTestResult,
) {
	if s == nil || s.db == nil ||
		!database.IsProjectTestResultTerminal(item.Status) ||
		!isMappingHypothesis(item) ||
		strings.TrimSpace(item.IntentID) == "" {
		return
	}
	factCount, err := s.db.CountProjectFactsForIntent(
		ctx,
		item.ProjectID,
		item.AssetID,
		item.IntentID,
	)
	if err != nil {
		log.Printf(
			"agent: 统计测绘 Hypothesis Facts 失败 hypothesis=%s: %v",
			item.ID,
			err,
		)
		return
	}
	if factCount == 0 {
		return
	}
	if _, err := s.recordMissionEvent(
		ctx,
		planningStrategicRequiredEvent,
		"hypothesis",
		item.ID,
		map[string]interface{}{
			"assetId":      item.AssetID,
			"hypothesisId": item.ID,
			"intentId":     item.IntentID,
			"factCount":    factCount,
		},
		fmt.Sprintf(
			"planning.strategic_required:%s:%s",
			item.ProjectID,
			item.AssetID,
		),
	); err != nil {
		log.Printf(
			"agent: 写入测绘结果 Strategic Planning 事件失败 hypothesis=%s: %v",
			item.ID,
			err,
		)
	}
}

func isMappingHypothesis(item database.ProjectTestResult) bool {
	if strings.EqualFold(strings.TrimSpace(item.AnalysisPhase), "mapping") ||
		strings.EqualFold(strings.TrimSpace(item.Technique), "mapping") {
		return true
	}
	if strings.TrimSpace(item.CoverageSpec) == "" {
		return false
	}
	var spec database.ProjectTestCoverageSpec
	if err := json.Unmarshal([]byte(item.CoverageSpec), &spec); err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(spec.TestDimension), "mapping")
}

func (s *Service) startAssetLeaseHeartbeat(
	parent context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	conversationID string,
	leaseOwner string,
	cancelWorker context.CancelCauseFunc,
) func() {
	if s == nil || s.db == nil || strings.TrimSpace(assetID) == "" {
		return func() {}
	}
	interval := coordinatedAssetLeaseTTL / 3
	if interval < 30*time.Second {
		interval = 30 * time.Second
	}
	done := make(chan struct{})
	var stopOnce sync.Once
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-parent.Done():
				return
			case <-done:
				return
			case <-ticker.C:
				var renewErr error
				for attempt := 1; attempt <= 3; attempt++ {
					renewCtx, renewCancel := context.WithTimeout(
						context.WithoutCancel(parent),
						5*time.Second,
					)
					renewErr = s.db.RenewProjectAssetWorkLease(
						renewCtx,
						projectID,
						ownerUserID,
						assetID,
						conversationID,
						leaseOwner,
						coordinatedAssetLeaseTTL,
					)
					renewCancel()
					if renewErr == nil || !database.IsDatabaseBusyError(renewErr) ||
						attempt == 3 {
						break
					}
					timer := time.NewTimer(workerRetryDelay(attempt))
					select {
					case <-parent.Done():
						timer.Stop()
						return
					case <-done:
						timer.Stop()
						return
					case <-timer.C:
					}
				}
				if renewErr != nil {
					if cancelWorker != nil {
						cancelWorker(renewErr)
					}
					return
				}
			}
		}
	}()
	return func() {
		stopOnce.Do(func() {
			close(done)
		})
	}
}

func (s *Service) requeueCoordinatedHypothesis(
	ctx context.Context,
	hypothesis database.ProjectTestResult,
	runErr error,
) error {
	return s.requeueCoordinatedHypothesisInternal(ctx, hypothesis, runErr, false)
}

func (s *Service) requeueCoordinatedHypothesisAfterModelFailure(
	ctx context.Context,
	hypothesis database.ProjectTestResult,
	runErr error,
) error {
	return s.requeueCoordinatedHypothesisInternal(ctx, hypothesis, runErr, true)
}

func (s *Service) requeueCoordinatedHypothesisInternal(
	ctx context.Context,
	hypothesis database.ProjectTestResult,
	runErr error,
	infrastructureFailure bool,
) error {
	if s == nil || s.db == nil || strings.TrimSpace(hypothesis.ID) == "" {
		return fmt.Errorf("Worker 假设不存在")
	}
	reasonPrefix := database.ProjectHypothesisTransientRetryPrefix
	if errors.Is(runErr, database.ErrAssetLeaseLost) {
		reasonPrefix = "asset_lease_lost"
	}
	reason := fmt.Sprintf(
		"%s attempt=%d/%d: %s",
		reasonPrefix,
		hypothesis.Attempts,
		workerExecutionMaxAttempts,
		truncateProjectText(runErr.Error(), 1000),
	)
	reset := s.db.ResetProjectHypothesisIfRunning
	if infrastructureFailure {
		reset = s.db.ResetProjectHypothesisAfterInfrastructureFailure
	}
	if err := reset(ctx, hypothesis.ID, reason); err != nil {
		return err
	}
	s.syncIntentNodeFromHypothesis(
		ctx,
		hypothesis.ProjectID,
		hypothesis.IntentID,
		database.ProjectExecutionOpen,
		reason,
	)
	return nil
}

func (s *Service) markCoordinatedHypothesisBlocked(
	ctx context.Context,
	hypothesis database.ProjectTestResult,
	runErr error,
) {
	if s == nil || s.db == nil || strings.TrimSpace(hypothesis.ID) == "" {
		return
	}
	executionState := database.ProjectExecutionBlocked
	stateReason := "worker_execution_failed"
	errorText := strings.ToLower(runErr.Error())
	if upstreamStreamFailure(runErr) {
		stateReason = "worker_upstream_stream_interrupted"
	} else if strings.Contains(errorText, "预算") ||
		strings.Contains(errorText, "timeout") ||
		strings.Contains(errorText, "deadline") {
		executionState = database.ProjectExecutionExhausted
		stateReason = "worker_budget_or_timeout"
	}
	s.markCoordinatedHypothesisState(
		ctx,
		hypothesis,
		executionState,
		database.ProjectOutcomeUnknown,
		stateReason,
		"Worker 调度执行失败",
		truncateProjectText(runErr.Error(), projectToolLongText),
	)
}

func classifyFailureCategory(text string) string {
	value := strings.ToLower(strings.TrimSpace(text))
	switch {
	case containsAnyText(value,
		"coverage case",
		"coverage_spec",
		"endpoint/parameter",
		"invalid_arguments",
		"platform_validation",
		"平台校验",
	):
		return database.FailureCategoryPlatformValidation
	case containsAnyText(value,
		"credential_missing",
		"missing credential",
		"缺少凭据",
		"需要凭据",
		"无法登录",
	):
		return database.FailureCategoryCredentialRequired
	case containsAnyText(value,
		"waf",
		"wzws",
		"cloudflare",
		"challenge",
		"网站防火墙",
		"安全狗",
		"雷池",
		"[access_block:waf]",
		"status 403",
		"status code 403",
		"403 forbidden",
		"493",
	):
		return database.FailureCategoryTargetWAF
	case containsAnyText(value,
		"target_unreachable",
		"unreachable",
		"connection refused",
		"no route to host",
		"no such host",
		"dns",
		"timed out",
		"timeout",
		"目标不可达",
		"连接被拒绝",
		"关站",
	):
		return database.FailureCategoryTargetUnreachable
	case containsAnyText(value,
		"dependency",
		"依赖缺失",
		"需要安装",
	):
		return database.FailureCategoryDependencyMissing
	case containsAnyText(value,
		"worker",
		"status code: 429",
		"status code: 500",
		"status code: 502",
		"status code: 503",
		"upstream",
		"模型",
		"调度执行失败",
	):
		return database.FailureCategoryWorkerFailure
	default:
		return ""
	}
}

func (s *Service) markCoordinatedHypothesisState(
	ctx context.Context,
	hypothesis database.ProjectTestResult,
	executionState string,
	outcomeState string,
	stateReason string,
	result string,
	evidence string,
) error {
	if s == nil || s.db == nil || strings.TrimSpace(hypothesis.ID) == "" {
		return fmt.Errorf("Worker 终态写入上下文不完整")
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	current, err := s.db.GetProjectTestResultByID(writeCtx, hypothesis.ProjectID, hypothesis.ID)
	if err != nil {
		log.Printf(
			"agent: 读取 Worker 终态失败 hypothesis=%s: %v",
			hypothesis.ID,
			err,
		)
		return err
	}
	if current == nil || database.IsProjectTestResultTerminal(current.Status) {
		return nil
	}
	current.ExecutionState = executionState
	current.OutcomeState = outcomeState
	current.StateReason = stateReason
	switch executionState {
	case database.ProjectExecutionOpen,
		database.ProjectExecutionRunning,
		database.ProjectExecutionDone:
		current.FailureCategory = ""
	default:
		if current.FailureCategory == "" {
			current.FailureCategory = classifyFailureCategory(
				stateReason + "\n" + result + "\n" + evidence,
			)
		}
	}
	if result != "" {
		current.Result = result
	}
	if evidence != "" {
		current.Evidence = evidence
	}
	current.Status = database.ProjectStatusFromExecution(executionState, outcomeState)
	current.LastFinishedAt = time.Now().UTC()
	current.UpdatedAt = time.Now().UTC()
	if _, err := s.db.UpsertProjectTestResult(writeCtx, *current); err != nil {
		log.Printf(
			"agent: 写入 Worker 终态失败 hypothesis=%s state=%s reason=%s: %v",
			hypothesis.ID,
			executionState,
			stateReason,
			err,
		)
		return err
	}
	s.syncIntentNodeFromHypothesis(
		writeCtx,
		current.ProjectID,
		current.IntentID,
		executionState,
		stateReason,
	)
	return nil
}

func (s *Service) syncIntentNodeFromHypothesis(
	ctx context.Context,
	projectID string,
	intentID string,
	executionState string,
	stateReason string,
) {
	intentID = strings.TrimSpace(intentID)
	if s == nil || s.db == nil || intentID == "" {
		return
	}
	node, err := s.db.GetProjectGraphNode(ctx, intentID, projectID)
	if err != nil || node == nil || node.Kind != "intent" {
		return
	}
	if _, err := s.db.ReconcileProjectIntentStatus(ctx, projectID, intentID); err != nil {
		log.Printf("agent: 同步意图状态失败 project=%s intent=%s: %v", projectID, intentID, err)
		return
	}
	node, err = s.db.GetProjectGraphNode(ctx, intentID, projectID)
	if err != nil || node == nil {
		return
	}
	if reason := strings.TrimSpace(stateReason); reason != "" &&
		!strings.Contains(node.Detail, reason) {
		if strings.TrimSpace(node.Detail) != "" {
			node.Detail += "\n\n"
		}
		node.Detail += "状态原因：" + reason
	}
	node.UpdatedAt = time.Now().UTC()
	_ = s.db.UpdateProjectGraphNode(ctx, *node)
}
