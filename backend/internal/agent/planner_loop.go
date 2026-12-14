package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func (s *Service) runCoordinatedMissionLoop(
	ctx context.Context,
	execution missionExecution,
	projectID string,
	stopAfterFirstWorkerRound bool,
	handle *backgroundOrchestration,
) (bool, error) {
	if handle == nil {
		return false, fmt.Errorf("协调任务缺少后台编排句柄")
	}
	plannerRounds := 0
	workers := coordinatedWorkerLimit(s.configSnapshot().AgentSubagentConcurrency)
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	projectArtifactOnly := missionUsesProjectArtifactWork(execution)
	workerCtx = withProjectArtifactWork(workerCtx, projectArtifactOnly)
	var (
		workerWG  sync.WaitGroup
		workerMu  sync.Mutex
		workerErr error
	)
	workerFatal := make(chan error, 1)
	setWorkerErr := func(err error) {
		if err == nil || ctx.Err() != nil {
			return
		}
		if !isGlobalLLMError(err) {
			log.Printf("agent orchestrator: Worker 槽位遇到可重试错误，将由监督器补位: %v", err)
			handle.signalPlanner()
			return
		}
		workerMu.Lock()
		if workerErr == nil {
			workerErr = err
		}
		workerMu.Unlock()
		select {
		case workerFatal <- err:
		default:
		}
		handle.signalPlanner()
	}
	workersStarted := false
	startWorkers := func() {
		for index := 0; index < workers; index++ {
			name := fmt.Sprintf("work#%d", index+1)
			workerWG.Add(1)
			go func() {
				defer workerWG.Done()
				runCoordinatedWorkerSlot(
					workerCtx,
					handle,
					coordinatedWorkerRestartDelay,
					func(slotCtx context.Context) {
						s.runCoordinatedWorkerLoop(slotCtx, projectID, name, handle, setWorkerErr)
					},
				)
			}()
		}
		workersStarted = true
	}
	defer func() {
		cancelWorkers()
		workerWG.Wait()
	}()
	if allowed, gateErr := s.enforceMissionExecutionState(
		ctx,
		projectID,
		execctx.UserID(ctx),
		handle,
	); gateErr != nil {
		return false, gateErr
	} else if !allowed {
		return false, nil
	}
	if !workersStarted {
		startWorkers()
		handle.signalWorkers()
		log.Printf(
			"agent orchestrator: Worker Pool 已启动 project=%s conversation=%s workers=%d",
			projectID,
			execctx.ConversationID(ctx),
			workers,
		)
	}
	if projectArtifactOnly {
		if err := s.releaseAssetFocusForArtifactStage(
			ctx,
			projectID,
			execctx.ConversationID(ctx),
			execctx.UserID(ctx),
		); err != nil {
			return false, err
		}
	}
	var currentFocus *database.ProjectAssetWork
	deferredAssets := make(map[string]bool)
	defer func() {
		cancelWorkers()
		workerWG.Wait()
		releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer releaseCancel()
		activeWorks, _ := s.db.ListActiveProjectAssetWorksForConversation(
			releaseCtx,
			projectID,
			execctx.UserID(ctx),
			execctx.ConversationID(ctx),
		)
		released, releaseErr := s.db.ReleaseProjectAssetWorksForConversation(
			releaseCtx,
			projectID,
			execctx.UserID(ctx),
			execctx.ConversationID(ctx),
			coordinatedAssetLeaseOwner(ctx, execctx.ConversationID(ctx)),
			database.AssetWorkQueued,
			"编排结束，释放会话全部 Web 资产租约",
		)
		if releaseErr != nil {
			log.Printf(
				"agent orchestrator: 释放会话资产租约失败 project=%s conversation=%s: %v",
				projectID,
				execctx.ConversationID(ctx),
				releaseErr,
			)
			return
		}
		for _, work := range activeWorks {
			s.auditAssetWork(
				releaseCtx,
				"asset_work.release",
				work.AssetID,
				"编排结束释放会话资产租约",
			)
		}
		focusAssetID := ""
		if currentFocus != nil {
			focusAssetID = currentFocus.AssetID
		}
		log.Printf(
			"agent orchestrator: 编排结束释放资产租约 project=%s conversation=%s active=%d focus=%s",
			projectID,
			execctx.ConversationID(ctx),
			released,
			focusAssetID,
		)
	}()
	resumeNextAsset := func() error {
		if projectArtifactOnly {
			return nil
		}
		next, err := s.coordinatedAssetFocus(ctx, projectID, deferredAssets)
		if err != nil {
			return err
		}
		if next == nil {
			return nil
		}
		currentFocus = next
		handle.signalPlanner()
		return nil
	}

	heartbeatInterval := coordinatedPlannerHeartbeat
	if heartbeatInterval <= 0 {
		heartbeatInterval = time.Minute
	}
	firstPlannerRound := true
	for {
		if allowed, gateErr := s.enforceMissionExecutionState(
			ctx,
			projectID,
			execctx.UserID(ctx),
			handle,
		); gateErr != nil {
			return false, gateErr
		} else if !allowed {
			return false, nil
		}
		isFirstPlannerRound := firstPlannerRound
		if firstPlannerRound {
			firstPlannerRound = false
		} else {
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case err := <-workerFatal:
				return false, err
			case <-handle.plannerChannel():
			case <-time.After(heartbeatInterval):
				if _, projectErr := s.db.GetActiveProject(
					ctx,
					projectID,
					strings.TrimSpace(execctx.UserID(ctx)),
				); projectErr == nil {
					s.emitAgentTrigger(
						ctx,
						database.AgentTriggerHeartbeat,
						"",
						nil,
						fmt.Sprintf(
							"heartbeat:%s:%d",
							execctx.ConversationID(ctx),
							time.Now().UTC().Unix()/int64(heartbeatInterval.Seconds()),
						),
					)
				}
			}
		}

		debounce := time.NewTimer(coordinatedTriggerDebounce)
	debounceLoop:
		for {
			select {
			case <-ctx.Done():
				debounce.Stop()
				return false, ctx.Err()
			case err := <-workerFatal:
				debounce.Stop()
				return false, err
			case <-handle.plannerChannel():
			case <-debounce.C:
				break debounceLoop
			}
		}
		roundGeneration, planningDirty := handle.beginPlannerRound()
		if !isFirstPlannerRound && !planningDirty {
			continue
		}
		pendingTriage, triageErr := s.db.ListAssetsNeedingHTTPTriage(
			ctx,
			projectID,
			execctx.UserID(ctx),
			200,
		)
		if triageErr != nil {
			return false, fmt.Errorf("读取待 HTTP Triage 资产失败: %w", triageErr)
		}
		if len(pendingTriage) > 0 {
			s.signalAssetHTTPTriage()
		}
		if err := s.bridgeLegacyAgentTriggers(ctx); err != nil {
			return false, fmt.Errorf("桥接兼容 Trigger 到 MissionEvent 失败: %w", err)
		}
		s.pruneDeferredAssets(ctx, projectID, deferredAssets)
		var assetFocus *database.ProjectAssetWork
		if !projectArtifactOnly {
			var focusErr error
			assetFocus, focusErr = s.coordinatedAssetFocus(ctx, projectID, deferredAssets)
			if focusErr != nil {
				return false, focusErr
			}
			if assetFocus == nil && len(pendingTriage) > 0 {
				select {
				case <-ctx.Done():
					return false, ctx.Err()
				case <-handle.workerChannel():
				case <-handle.plannerChannel():
				case <-time.After(time.Second):
				}
				continue
			}
		}
		currentFocus = assetFocus
		countActive := func() (int, error) {
			if projectArtifactOnly {
				return s.db.CountActiveAssetlessProjectHypothesesForConversation(
					ctx,
					projectID,
					execctx.ConversationID(ctx),
				)
			}
			if assetFocus != nil {
				return s.db.CountRunnableProjectHypothesesForConversationAsset(
					ctx,
					projectID,
					execctx.ConversationID(ctx),
					assetFocus.AssetID,
				)
			}
			return s.db.CountActiveProjectHypothesesForConversation(
				ctx,
				projectID,
				execctx.ConversationID(ctx),
			)
		}
		beforeActive, countErr := countActive()
		if countErr != nil {
			return false, countErr
		}
		missionEvents, missionEventErr := s.pendingPlannerMissionEvents(
			ctx,
			projectID,
			execctx.UserID(ctx),
		)
		if missionEventErr != nil {
			return false, fmt.Errorf("读取 MissionEvent 失败: %w", missionEventErr)
		}
		plannerTriggers := plannerTriggersFromMissionEvents(missionEvents)
		mirroredTriggerIDs := plannerTriggerIDs(plannerTriggers)
		domainMissionEvents := plannerDomainMissionEvents(missionEvents)
		missionEventThrough := int64(0)
		if len(missionEvents) > 0 {
			missionEventThrough = missionEvents[len(missionEvents)-1].Sequence
		}
		invocation := resolvePlanningInvocation(
			isFirstPlannerRound,
			plannerTriggers,
			domainMissionEvents,
			beforeActive,
		)
		task := coordinatedPlannerTask(execution.Plan)
		task += renderPlanningInvocation(invocation)
		task += "\n\n【本轮 Trigger】\n" + renderPlannerTriggers(
			plannerTriggerSummaries(plannerTriggers),
		)
		task += renderUntrustedPlannerData("mission-events", renderMissionEvents(domainMissionEvents))
		if invocation.Kind == planningInvocationStrategic {
			if missionState, stateErr := s.buildMissionStateWithCompletion(
				ctx,
				projectID,
				execctx.UserID(ctx),
				handle,
			); stateErr != nil {
				log.Printf("agent orchestrator: 构建 Planner MissionState 失败: %v", stateErr)
			} else {
				task += renderUntrustedPlannerData("mission-state", renderMissionStateBrief(missionState))
			}
		}
		if feedback := handle.takeFeedback(); len(feedback) > 0 {
			task += "\n\n【主 Agent 人工纠偏】\n- " + strings.Join(feedback, "\n- ")
		}
		if _, syncErr := s.db.ReconcileAgentPlannerTodos(
			ctx,
			execctx.ConversationID(ctx),
			projectID,
		); syncErr != nil {
			log.Printf(
				"agent orchestrator: 对账 Planner Todo 失败 conversation=%s: %v",
				execctx.ConversationID(ctx),
				syncErr,
			)
		}
		if todos, todoErr := s.db.ListAgentPlannerTodos(ctx, execctx.ConversationID(ctx)); todoErr == nil {
			task += renderPlannerTodos(todos)
		}
		plannerCtx := ctx
		if assetFocus != nil {
			plannerCtx = execctx.WithAssetID(ctx, assetFocus.AssetID)
			task += coordinatedAssetFocusTask(*assetFocus)
			profile := s.resolveWorkProfileForWork(assetFocus)
			task += renderWorkProfileBrief(profile)
			plannerCtx = workProfileContext(plannerCtx, profile)
		} else {
			profile := s.resolveWorkProfileForMission(execution)
			task += "\n\n【项目级工作】\n当前执行源码、二进制或项目级工作，不领取网络资产焦点。"
			task += renderWorkProfileBrief(profile)
			plannerCtx = workProfileContext(plannerCtx, profile)
		}
		planningScope := database.PlanningProjectScope(projectID)
		if assetFocus != nil {
			planningScope = database.PlanningAssetScope(assetFocus.AssetID)
		}
		planningOwner := execctx.ConversationID(ctx) + ":planner:" + randomID()
		planningLease, leaseErr := s.db.AcquirePlanningLease(
			ctx,
			projectID,
			planningScope,
			planningOwner,
			coordinatedPlanningLeaseTTL,
		)
		if leaseErr != nil {
			if errors.Is(leaseErr, database.ErrPlanningLeaseBusy) {
				time.AfterFunc(coordinatedPlanningLeaseWait, handle.signalPlanner)
				continue
			}
			return false, fmt.Errorf("获取 Planner 规划租约失败: %w", leaseErr)
		}
		planningState := execctx.NewPlanningState(
			planningLease.ScopeKey,
			planningLease.Owner,
			planningLease.Version,
		)
		plannerCtx = execctx.WithPlanningState(plannerCtx, planningState)
		leaseCtx, stopLeaseHeartbeat := context.WithCancel(ctx)
		leaseLost := make(chan error, 1)
		go func(lease database.PlanningLease) {
			ticker := time.NewTicker(coordinatedPlanningRenew)
			defer ticker.Stop()
			for {
				select {
				case <-leaseCtx.Done():
					return
				case <-ticker.C:
					renewCtx, cancel := context.WithTimeout(leaseCtx, 3*time.Second)
					err := s.db.RenewPlanningLease(renewCtx, lease, coordinatedPlanningLeaseTTL)
					cancel()
					if err != nil {
						if !errors.Is(err, database.ErrPlanningLeaseLost) {
							log.Printf(
								"agent orchestrator: 续租 Planner 规划租约失败 project=%s scope=%s: %v",
								lease.ProjectID,
								lease.ScopeKey,
								err,
							)
							continue
						}
						select {
						case leaseLost <- err:
						default:
						}
						return
					}
				}
			}
		}(*planningLease)
		stopPlanningLease := func() {
			stopLeaseHeartbeat()
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			if err := s.db.ReleasePlanningLease(releaseCtx, *planningLease); err != nil &&
				!errors.Is(err, database.ErrPlanningLeaseLost) {
				log.Printf(
					"agent orchestrator: 释放 Planner 规划租约失败 project=%s scope=%s: %v",
					projectID,
					planningScope,
					err,
				)
			}
			cancel()
		}
		if !workersStarted {
			startWorkers()
			handle.signalWorkers()
		}
		plannerInterruptCtx, cancelPlanner := context.WithCancelCause(plannerCtx)
		plannerDone := make(chan error, 1)
		go func() {
			_, plannerRunErr := s.runCoordinatedPlannerWithRetry(plannerInterruptCtx, task)
			plannerDone <- plannerRunErr
		}()
		var plannerErr error
		select {
		case plannerErr = <-plannerDone:
		case fatalErr := <-workerFatal:
			cancelPlanner(fatalErr)
			plannerErr = <-plannerDone
			if !isGlobalLLMError(plannerErr) {
				plannerErr = fatalErr
			}
		case lostErr := <-leaseLost:
			cancelPlanner(lostErr)
			plannerErr = <-plannerDone
			if plannerErr == nil || !isGlobalLLMError(plannerErr) {
				plannerErr = lostErr
			}
		case <-ctx.Done():
			cancelPlanner(ctx.Err())
			<-plannerDone
			stopPlanningLease()
			return false, ctx.Err()
		}
		cancelPlanner(nil)
		stopPlanningLease()
		if plannerErr != nil {
			if beforeActive == 0 && isGlobalLLMError(plannerErr) {
				role := llmCircuitRoleForOrchestration(plannerErr.Error())
				if role == "main" {
					role = "planner"
				}
				return false, s.observeLLMErrorForRole(role, plannerErr)
			}
			if beforeActive == 0 {
				return false, fmt.Errorf("Planner 第 %d 轮规划失败: %w", plannerRounds+1, plannerErr)
			}
			log.Printf(
				"agent orchestrator: Planner 第 %d 轮失败，已有 %d 条可执行假设，Worker 继续运行: %v",
				plannerRounds+1,
				beforeActive,
				plannerErr,
			)
		} else {
			if missionEventThrough > 0 {
				mission, missionErr := s.db.GetMissionForProject(
					ctx,
					projectID,
					execctx.UserID(ctx),
				)
				if missionErr != nil {
					return false, fmt.Errorf("读取 Mission 消费游标失败: %w", missionErr)
				}
				if mission != nil {
					if err := s.acknowledgeMissionEvents(
						ctx,
						mission.ID,
						missionEventThrough,
						mirroredTriggerIDs...,
					); err != nil {
						return false, fmt.Errorf("标记 MissionEvent 已消费失败: %w", err)
					}
				}
			}
			plannerRounds++
			coordinatedStateFromContext(ctx).markPlannerReady()
			if handle.leaseOwner != "" {
				healthCtx, healthCancel := context.WithTimeout(ctx, 3*time.Second)
				if _, err := s.db.MarkAgentOrchestrationHealthy(
					healthCtx,
					execctx.ConversationID(ctx),
					handle.leaseOwner,
					handle.controlVersion,
				); err != nil {
					log.Printf(
						"agent orchestrator: 重置模型退避计数失败 conversation=%s: %v",
						execctx.ConversationID(ctx),
						err,
					)
				}
				healthCancel()
			}
		}
		if handle.planningChangedSince(roundGeneration) {
			handle.signalPlannerWakeOnly()
		}
		if !workersStarted {
			startWorkers()
		}
		handle.signalWorkers()

		afterActive, countErr := countActive()
		if countErr != nil {
			return false, countErr
		}
		if afterActive == 0 {
			if assetFocus != nil {
				pendingEvents, pendingErr := s.pendingPlannerMissionEvents(
					ctx,
					projectID,
					execctx.UserID(ctx),
				)
				if pendingErr != nil {
					return false, fmt.Errorf("读取资产待消费 MissionEvent 失败: %w", pendingErr)
				}
				if missionEventsAffectAsset(pendingEvents, assetFocus.AssetID) {
					handle.signalPlanner()
					continue
				}
				exhausted, budgetReason, budgetErr := s.assetFocusBudgetStatus(
					ctx,
					projectID,
					assetFocus.AssetID,
				)
				if budgetErr != nil {
					return false, budgetErr
				}
				if exhausted {
					if _, pauseErr := s.db.PauseRunningProjectHypothesesForConversation(
						ctx,
						projectID,
						execctx.ConversationID(ctx),
						"budget_exhausted: 资产探索预算耗尽，保留为可恢复测试债务",
					); pauseErr != nil {
						return false, fmt.Errorf("暂停预算耗尽假设失败: %w", pauseErr)
					}
					if _, releaseErr := s.releaseAssetAfterRound(
						ctx,
						projectID,
						execctx.UserID(ctx),
						assetFocus.AssetID,
						execctx.ConversationID(ctx),
						assetFocus.LeaseOwner,
						"budget_exhausted",
						budgetReason,
					); releaseErr != nil {
						return false, fmt.Errorf("释放预算耗尽资产失败: %w", releaseErr)
					}
					deferredAssets[assetFocus.AssetID] = true
					if handle != nil {
						handle.clearPrimaryAsset(assetFocus.AssetID)
					}
					assetFocus = nil
					currentFocus = nil
					if err := resumeNextAsset(); err != nil {
						return false, fmt.Errorf("立即切换下一资产失败: %w", err)
					}
					continue
				}
				closeout, closeoutErr := s.db.AssetCloseoutStatus(
					ctx,
					projectID,
					execctx.UserID(ctx),
					assetFocus.AssetID,
				)
				if closeoutErr != nil {
					return false, closeoutErr
				}
				if closeout.CanClose {
					if completeErr := s.db.CompleteProjectAssetWork(
						ctx,
						projectID,
						execctx.UserID(ctx),
						assetFocus.AssetID,
						execctx.ConversationID(ctx),
						assetFocus.LeaseOwner,
						"资产关闭门禁通过",
					); completeErr == nil {
						s.auditAssetWork(
							ctx,
							"asset_work.complete",
							assetFocus.AssetID,
							"资产关闭门禁通过",
						)
						if handle != nil {
							handle.clearPrimaryAsset(assetFocus.AssetID)
						}
						assetFocus = nil
						currentFocus = nil
						if err := resumeNextAsset(); err != nil {
							return false, fmt.Errorf("立即切换下一资产失败: %w", err)
						}
						continue
					}
				}
				missing := strings.TrimSpace(strings.Join(closeout.Missing, "；"))
				if missing == "" {
					missing = "资产关闭门禁未通过"
				}
				if _, releaseErr := s.releaseAssetAfterRound(
					ctx,
					projectID,
					execctx.UserID(ctx),
					assetFocus.AssetID,
					execctx.ConversationID(ctx),
					assetFocus.LeaseOwner,
					"closeout_not_met",
					missing,
				); releaseErr != nil {
					return false, fmt.Errorf("释放待跟进资产失败: %w", releaseErr)
				}
				deferredAssets[assetFocus.AssetID] = true
				if handle != nil {
					handle.clearPrimaryAsset(assetFocus.AssetID)
				}
				assetFocus = nil
				currentFocus = nil
				if err := resumeNextAsset(); err != nil {
					return false, fmt.Errorf("立即切换下一资产失败: %w", err)
				}
				continue
			}
			if !s.projectHasOpenGoals(ctx, projectID) {
				if pending, pendingErr := s.countPendingPlannerEvents(
					ctx,
					projectID,
					execctx.UserID(ctx),
				); pendingErr == nil && pending > 0 {
					handle.signalPlanner()
					continue
				}
				completion, completionErr := s.EvaluateMissionCompletion(
					ctx,
					projectID,
					execctx.UserID(ctx),
				)
				if completionErr != nil {
					return false, fmt.Errorf("Mission 完成评估失败: %w", completionErr)
				}
				if completion.Ready {
					completed, completeErr := s.TryCompleteMission(
						ctx,
						projectID,
						execctx.UserID(ctx),
					)
					if completeErr != nil {
						return false, fmt.Errorf("Mission 完成落库失败: %w", completeErr)
					}
					if completed != nil {
						completion = completed
					}
					if auditErr := s.auditMissionControl(
						ctx,
						execctx.UserID(ctx),
						completion.MissionID,
						"complete",
						map[string]interface{}{
							"outcome": completion.Outcome,
							"source":  "orchestrator",
						},
					); auditErr != nil {
						log.Printf("agent: Mission 自动完成审计写入失败 mission=%s: %v", completion.MissionID, auditErr)
					}
					return false, nil
				}
				if _, eventErr := s.recordMissionEvent(
					ctx,
					"mission.completion_rejected",
					"mission",
					completion.MissionID,
					map[string]interface{}{
						"missingChecks": completion.MissingChecks,
						"outcome":       completion.Outcome,
					},
					fmt.Sprintf(
						"mission.completion_rejected:%s:%s",
						completion.MissionID,
						missionCompletionBlockerKey(completion),
					),
				); eventErr != nil {
					log.Printf("agent: Mission 拒绝完成事件写入失败 mission=%s: %v", completion.MissionID, eventErr)
				}
				continue
			}
			if beforeActive == 0 {
				return false, fmt.Errorf(
					"Planner 第 %d 轮未写回可执行假设，且没有运行中的 Worker",
					plannerRounds,
				)
			}
		}
		workerMu.Lock()
		runErr := workerErr
		workerMu.Unlock()
		if runErr != nil {
			return false, runErr
		}
		if stopAfterFirstWorkerRound && beforeActive > 0 {
			return true, nil
		}
	}
}

func coordinatedPlannerTask(plan missionPlan) string {
	var builder strings.Builder
	builder.WriteString("本轮任务：")
	if objective := strings.TrimSpace(plan.Objective); objective != "" {
		builder.WriteString(objective)
	} else {
		builder.WriteString("分析当前项目态势并规划高价值测试假设")
	}
	if len(plan.SourceRoots) > 0 {
		builder.WriteString("\n源码范围：")
		builder.WriteString(strings.Join(plan.SourceRoots, "、"))
	}
	if targets := formatMissionTargets(plan); targets != "" && targets != "未指定" {
		builder.WriteString("\n授权目标：")
		builder.WriteString(targets)
	}
	if criteria := strings.TrimSpace(plan.CompletionCriteria); criteria != "" {
		builder.WriteString("\n完成条件：")
		builder.WriteString(criteria)
	}
	builder.WriteString(
		"\n平台已注入 PlanningBrief 和 MissionEvent。PlanningBrief 是主要依据；MissionEvent 只说明本轮态势变化。" +
			"默认不再调用 project_graph_overview、project_list 或历史查询；只有 Brief 明确 truncated=true 且缺少某个关键字段时才能补查，每轮最多补查 2 次。" +
			"这 2 次包含 project_get、project_mission_state、project_list_*、project_asset_*、read_artifact 和 read_skill；后端会阻断第 3 次以及相同快照的重复读取。" +
			"读取被阻断只表示该结果未采用，不是 Planner 执行失败；收到阻断后不得再次读取，必须基于已有信息推进或结束本轮。" +
			"\n你不是执行者。新增方向只能调用 planner_add_intents 一次批量提交；确认 Goal 完成只能调用 project_prove_goal；Todo 已预注入，不要调用 planner_todo_list，只使用 planner_todo_update 更新。" +
			"\n先消费当前资产最新的 work.outcome_recorded。只有 Web 宽泛目录/参数扫描同时缺少可靠证据，且结论仅由 SPA、兜底页、少量固定路径或未真正执行的扫描产生时，才视为证据不足；不得仅因为 Technique 是 direct_intent 或 coverage_spec 为空就否定 tested_clean。" +
			"\n当前资产必须已授权、HTTP 探测完成、非重复、非阻断且可测试；不合格时不得创建测试意图，让调度器领取下一个高分可用资产。新建意图前，先审计当前资产有没有相同或类似的工作正在执行或已经完成，避免重复工作；发现重复就不要再新建意图。续接旧工作时必须填写 parent_intent_id 并写明“续接 intent <id>”，保持深度优先于广度。" +
			"\n如果 Goal 未完成且当前没有任何 open/running Hypothesis，本轮至少提交 1 条新方向；没有新方向时不要调用 planner_add_intents，直接结束本轮。" +
			"\nWeb 资产每轮最多 1 条新方向；源码、二进制或项目级最多 4 条。只提交未被 open/running/recent outcome 覆盖的方向。" +
			"\n新方向必须写清目标、为什么现在做、预期证据和停止条件；事实来源只能使用 PlanningBrief 中真实 confirmed Fact/Finding ID，禁止编造。" +
			"\n不要调用 project_submit_planning_decision。审批表式 PlanningDecision 不再用于 Planner；由后端根据 planner_add_intents 的简单参数完成 Registry、去重和 Hypothesis 注册。",
	)
	return builder.String()
}

func (s *Service) runCoordinatedPlannerWithRetry(ctx context.Context, task string) (string, error) {
	var lastErr error
	var lastResult string
	for attempt := 1; attempt <= coordinatedPlannerAttempts; attempt++ {
		result, err := s.runCoordinatedPlanner(ctx, task)
		if err == nil {
			return result, nil
		}
		if strings.TrimSpace(result) != "" {
			lastResult = result
		}
		lastErr = err
		if attempt >= coordinatedPlannerAttempts ||
			!s.streamErrorRetryableForRole("planner", err) {
			return lastResult, err
		}
		delay := coordinatedPlannerRetryBase * time.Duration(attempt)
		log.Printf(
			"agent orchestrator: Planner 第 %d 次尝试遇到瞬时流错误，%s 后重试: %v",
			attempt,
			delay,
			err,
		)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return lastResult, ctx.Err()
		case <-timer.C:
		}
	}
	return lastResult, lastErr
}

func upstreamStreamFailure(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "【规划者实时纠偏】") ||
		strings.Contains(message, "本次工具调用未执行。请立即按上述纠偏") {
		return false
	}
	if strings.Contains(message, "restore the original arguments") ||
		(strings.Contains(message, "tool_calls") &&
			strings.Contains(message, "arguments must be a string containing a complete json object")) {
		return false
	}
	for _, marker := range []string{
		"failed to receive stream chunk",
		"failed to stream tool call",
		"client.timeout",
		"while reading body",
		"unexpected end of json input",
		"unexpected eof",
		"connection reset by peer",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func streamErrorRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errSubagentModelTimeout) ||
		errors.Is(err, errSubagentUnexecutedToolCall) {
		return true
	}
	if upstreamStreamFailure(err) {
		return true
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "【规划者实时纠偏】") ||
		strings.Contains(message, "本次工具调用未执行。请立即按上述纠偏") {
		return false
	}
	if strings.Contains(message, "restore the original arguments") ||
		(strings.Contains(message, "tool_calls") &&
			strings.Contains(message, "arguments must be a string containing a complete json object")) {
		return false
	}
	for _, marker := range []string{
		"temporarily unavailable",
		"bad gateway",
		"internal server error",
		"rate limit",
		"status code: 429",
		"status code: 500",
		"status code: 502",
		"status code: 503",
		"status code: 504",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (s *Service) runCoordinatedPlanner(ctx context.Context, task string) (string, error) {
	task = strings.TrimSpace(task)
	if task == "" {
		return "", fmt.Errorf("Planner 任务不能为空")
	}
	runner := s.subagents
	if runner == nil {
		runner = newSubAgentRunner(s)
	}
	return runner.runWithOptions(
		ctx,
		task,
		subagentModeReadWrite,
		"",
		"planner",
		"Planner",
		"",
		"",
		"",
		nil,
	)
}
