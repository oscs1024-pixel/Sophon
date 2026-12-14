package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
	"sophon/internal/database"
	"sophon/internal/execctx"
)

const (
	pentToolExecute           = "pent_agent_execute"
	pentToolPlanHypotheses    = "pent_agent_plan_hypotheses"
	pentToolExecuteHypothesis = "pent_agent_execute_hypothesis"
	maxSubagentSkills         = 5
)

var errSubagentMaxIterationsReached = errors.New("subagent max iterations reached")
var errSubagentTimeBudgetExhausted = errors.New("subagent time budget exhausted")
var errSubagentModelTimeout = errors.New("subagent model request timeout")
var errSubagentUnexecutedToolCall = errors.New("subagent returned tool call syntax without executing it")

var subAgentToolNames = []string{
	pentToolExecute,
	pentToolPlanHypotheses,
	pentToolExecuteHypothesis,
}

// 合并前的旧工具名：不再暴露给模型，但保留调用提示，避免历史提示词或子 Agent 生成旧名时中断。
var subAgentLegacyToolHints = map[string]string{
	"pent_agent_run_pentest_task":      `请改用 pent_agent_execute：{"task":"<任务描述>","mode":"execute","mcp":"all|none|服务名/工具名"}`,
	"pent_agent_analyze_vulnerability": `请改用 pent_agent_execute：{"task":"<漏洞描述、PoC、影响范围>","mode":"analyze"}`,
	"pent_agent_diagnose":              `请改用 pent_agent_execute：{"task":"<目标 URL / IP / 域名>","mode":"diagnose"}`,
	"pent_agent_status":                `该工具已下线：子 Agent 执行结果会直接回传到当前对话，不再单独查询状态`,
}

func newSubAgentTools(service *Service) []tool.BaseTool {
	runner := service.subagents
	if runner == nil {
		runner = newSubAgentRunner(service)
	}
	return []tool.BaseTool{
		&jsonTool{
			name: pentToolExecute,
			desc: "调用渗透子 Agent 执行任务。mode 决定能力模式：" +
				"execute（默认，通用渗透测试任务）、analyze（只读分析漏洞信息并给出修复建议）、" +
				"diagnose（对目标做无破坏性安全诊断）。子 Agent 使用受限工具集执行并返回结果，" +
				"支持端口扫描、漏洞探测、Web 安全测试、信息收集等。",
			params: map[string]*schema.ParameterInfo{
				"task":         stringParam("任务描述；mode=analyze 时填漏洞描述/PoC/影响范围，mode=diagnose 时填目标 URL/IP/域名", true),
				"mode":         stringParam("能力模式：execute（默认）| analyze | diagnose | " + subagentModeHelp),
				"mcp":          stringParam("MCP 工具继承策略：all（默认）| none | 服务名/工具名/server__tool 列表"),
				"worker_focus": stringParam("本次 Worker 工作身份，例如“文件上传与路径审计”；不替代用户角色"),
				"skills":       stringArrayParam("可选：推荐 1-3 个全局方法包作为 Worker 的启发式参考；不是执行前置门禁"),
			},
			run: func(ctx context.Context, raw string) (string, error) {
				var request struct {
					Task        string   `json:"task"`
					Mode        string   `json:"mode"`
					MCP         string   `json:"mcp"`
					WorkerFocus string   `json:"worker_focus"`
					Skills      []string `json:"skills"`
				}
				if err := decodeToolArgs(raw, &request); err != nil {
					return "", err
				}
				if strings.TrimSpace(request.Task) == "" {
					return "", fmt.Errorf("task 不能为空")
				}
				skills, err := service.normalizeSubagentSkills(ctx, request.Skills)
				if err != nil {
					return "", err
				}
				task := strings.TrimSpace(request.Task)
				focus := normalizeWorkerFocus(request.WorkerFocus)
				agentName := "SubAgent"
				agentKind := "subagent"
				if focus != "" {
					agentName = focus
					agentKind = "worker"
				}
				switch strings.ToLower(strings.TrimSpace(request.Mode)) {
				case "analyze", "analysis":
					return runner.runWithOptions(ctx, fmt.Sprintf(
						"请对以下漏洞信息进行专业分析，包括：风险等级、影响范围、利用方式、修复建议。\n\n%s",
						task,
					), subagentModeReadOnly, request.MCP, agentKind, agentName, "", "", focus, skills)
				case "diagnose", "diagnosis":
					return runner.runWithOptions(ctx, fmt.Sprintf(
						"请对以下目标进行安全诊断和初步评估：%s\n\n包括：可达性、开放服务、常见漏洞面等。",
						task,
					), subagentModeExecute, request.MCP, agentKind, agentName, "", "", focus, skills)
				default:
					return runner.runWithOptions(
						ctx,
						task,
						request.Mode,
						request.MCP,
						agentKind,
						agentName,
						"",
						"",
						focus,
						skills,
					)
				}
			},
		},
		&singleStringTool{
			name:      pentToolPlanHypotheses,
			desc:      "以 Planner 身份分析项目资产和已有事实，规划结构化测试假设，不直接执行漏洞利用。",
			param:     "planning_task",
			paramDesc: "本轮规划目标、限制和重点关注方向",
			run: func(ctx context.Context, value string) (string, error) {
				return runner.runWithOptions(
					ctx,
					value,
					subagentModeReadWrite,
					"",
					"planner",
					"Planner",
					"",
					"",
					"",
					nil,
				)
			},
		},
		&jsonTool{
			name: pentToolExecuteHypothesis,
			desc: "以 Worker 身份领取一个测试假设，独立执行并写回结果或漏洞证据。",
			params: map[string]*schema.ParameterInfo{
				"hypothesis_id": stringParam("测试假设 id", true),
				"worker_focus":  stringParam("本次 Worker 工作身份，例如“SQL 注入与鉴权审计”"),
				"skills":        stringArrayParam("可选：推荐 1-3 个全局方法包作为 Worker 的启发式参考；不是执行前置门禁"),
			},
			run: func(ctx context.Context, raw string) (string, error) {
				var request struct {
					HypothesisID string   `json:"hypothesis_id"`
					WorkerFocus  string   `json:"worker_focus"`
					Skills       []string `json:"skills"`
				}
				if err := decodeToolArgs(raw, &request); err != nil {
					return "", err
				}
				skills, err := service.normalizeSubagentSkills(ctx, request.Skills)
				if err != nil {
					return "", err
				}
				_, userID, projectID, err := service.currentProject(ctx)
				if err != nil {
					return "", err
				}
				hypothesis, err := service.db.GetProjectTestResultByID(ctx, projectID, request.HypothesisID)
				if err != nil {
					return "", fmt.Errorf("测试假设不存在: %w", err)
				}
				if _, ok := database.NormalizeProjectTestResultStatus(hypothesis.Status); !ok {
					return "", fmt.Errorf("测试假设状态不合法")
				}
				if database.IsProjectTestResultTerminal(hypothesis.Status) {
					return "", fmt.Errorf("测试假设已经结束，不能重复执行")
				}
				if err := service.ensureWorkProfileForIntent(ctx, userID, projectID, hypothesis); err != nil {
					return "", err
				}
				preclaimed := false
				_, isSubagent := execctx.Subagent(ctx)
				if execution, ok := missionExecutionFromContext(ctx); ok &&
					execution.Plan.Coordinated &&
					!isSubagent {
					conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
					leaseOwner := coordinatedAssetLeaseOwner(ctx, conversationID)
					activeWorks, listErr := service.db.ListActiveProjectAssetWorksForConversation(
						ctx,
						projectID,
						userID,
						conversationID,
					)
					if listErr != nil {
						return "", fmt.Errorf("校验资产租约失败: %w", listErr)
					}
					assetActive := false
					for _, work := range activeWorks {
						if work.AssetID == hypothesis.AssetID && work.LeaseOwner == leaseOwner {
							assetActive = true
							break
						}
					}
					if !assetActive {
						return "", fmt.Errorf(
							"资产尚未被协调 Worker Pool 激活，不能直接执行 Hypothesis；请等待 Worker 领取或使用 project_add_intent",
						)
					}
					hypothesis, err = service.db.ClaimProjectHypothesisForConversationAssetLease(
						ctx,
						projectID,
						userID,
						conversationID,
						leaseOwner,
						hypothesis.AssetID,
						hypothesis.ID,
						coordinatedAssetLeaseTTL,
					)
					if err != nil {
						return "", fmt.Errorf("原子领取测试假设失败: %w", err)
					}
					if hypothesis == nil {
						return "", fmt.Errorf("测试假设已被其他 Worker 领取，或同一资产已有运行中任务")
					}
					preclaimed = true
					defer func() {
						writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
						defer cancel()
						_ = service.db.ResetProjectHypothesisIfRunning(
							writeCtx,
							hypothesis.ID,
							"Directed Worker 未写回最终状态，已释放为待重试",
						)
					}()
				}
				workerCtx := execctx.WithAssetID(ctx, hypothesis.AssetID)
				workerCtx = workProfileContext(
					workerCtx,
					service.resolveWorkProfileForHypothesis(*hypothesis),
				)
				profile := service.resolveWorkProfileForHypothesis(*hypothesis)
				releaseResource, err := service.acquireResourceSlot(workerCtx, profile.ResourceClass)
				if err != nil {
					return "", err
				}
				if preclaimed {
					leaseCtx, cancelLease := context.WithCancelCause(workerCtx)
					defer cancelLease(nil)
					workerCtx = leaseCtx
					stopHeartbeat := service.startAssetLeaseHeartbeat(
						workerCtx,
						projectID,
						userID,
						hypothesis.AssetID,
						execctx.ConversationID(ctx),
						coordinatedAssetLeaseOwner(ctx, execctx.ConversationID(ctx)),
						cancelLease,
					)
					defer stopHeartbeat()
				}
				prompt := service.hypothesisWorkerPrompt(workerCtx, *hypothesis, preclaimed)
				focus := normalizeWorkerFocus(request.WorkerFocus)
				agentName := "Worker"
				if focus != "" {
					agentName = focus
				}
				result, runErr := runner.runWithOptions(
					workerCtx,
					prompt,
					subagentModeExecute,
					"",
					"worker",
					agentName,
					hypothesis.IntentID,
					request.HypothesisID,
					focus,
					skills,
				)
				releaseResource()
				return result, runErr
			},
		},
	}
}

func (s *Service) hypothesisWorkerPrompt(
	_ context.Context,
	hypothesis database.ProjectTestResult,
	preclaimed ...bool,
) string {
	prompt := fmt.Sprintf(
		"假设 id：%s\n意图 id：%s\n资产 id：%s\n测试维度：%s\n测试技术：%s\n规划依据：%s\n预期证据：%s\n优先级：%d\n执行状态：%s/%s",
		hypothesis.ID,
		orDefaultProjectToolValue(hypothesis.IntentID, "-"),
		hypothesis.AssetID,
		hypothesis.Dimension,
		orDefaultProjectToolValue(hypothesis.Technique, "-"),
		orDefaultProjectToolValue(hypothesis.Rationale, "-"),
		orDefaultProjectToolValue(hypothesis.Expected, "-"),
		hypothesis.Priority,
		orDefaultProjectToolValue(hypothesis.ExecutionState, hypothesis.Status),
		orDefaultProjectToolValue(hypothesis.OutcomeState, "unknown"),
	)
	if phase := strings.TrimSpace(hypothesis.AnalysisPhase); phase != "" {
		prompt += "\n审计阶段：" + phase
	}
	if len(hypothesis.Requires) > 0 {
		prompt += "\n已满足的前置 Fact key：" + strings.Join(hypothesis.Requires, "、")
	}
	if len(hypothesis.Produces) > 0 {
		prompt += "\n预期产出 Fact key：" + strings.Join(hypothesis.Produces, "、") +
			"；形成有效结论后使用 project_record_fact 按对应 key 写回，intent_id 使用上方意图 id，并提供 evidence 与 confidence；无证据不得伪造"
	}
	if len(preclaimed) > 0 && preclaimed[0] {
		prompt += "\n该假设已由平台 Worker 调度器原子领取为 running，不要再调用 project_start_hypothesis；完成后必须写回 project_complete_hypothesis 终态。"
	}
	return prompt
}

func (s *Service) prepareCoordinatedMission(ctx context.Context) (bool, error) {
	execution, ok := missionExecutionFromContext(ctx)
	if !ok ||
		normalizeAgentMode(execution.AgentMode) == agentModeFast ||
		!execution.Plan.Coordinated ||
		s == nil ||
		s.db == nil {
		return false, nil
	}
	projectID := strings.TrimSpace(execctx.ProjectID(ctx))
	if projectID == "" {
		return false, nil
	}
	s.ensureMissionTargetAssets(
		ctx,
		execctx.UserID(ctx),
		projectID,
		execution.Plan.PentestTargets,
	)
	handoff, err := s.db.ReassignOrphanedProjectHypothesesToConversation(
		ctx,
		projectID,
		execctx.ConversationID(ctx),
		execctx.UserID(ctx),
		execctx.RunID(ctx),
	)
	if err != nil {
		return false, fmt.Errorf("接管已删除会话的项目任务失败: %w", err)
	}
	if handoff.Count > 0 {
		s.auditProjectHypothesisHandoff(ctx, projectID, handoff)
	}
	if existing := s.orchestrationFor(execctx.ConversationID(ctx)); existing != nil {
		status, _ := existing.snapshot()["status"].(string)
		if status == "running" {
			coordinatedStateFromContext(ctx).markPlannerReady()
			if s.projectHasCompletedWorkerWork(ctx, projectID) {
				coordinatedStateFromContext(ctx).markWorkerCompleted()
			}
			existing.signalPlanner()
			existing.signalWorkers()
			return true, nil
		}
	}
	if existing := s.orchestrationFor(execctx.ConversationID(ctx)); existing != nil {
		status, _ := existing.snapshot()["status"].(string)
		if status == "paused" {
			if _, err := s.db.ReassignPausedLegacyProjectHypothesesToConversation(
				ctx,
				projectID,
				execctx.ConversationID(ctx),
				execctx.RunID(ctx),
			); err != nil {
				return false, fmt.Errorf("接管历史暂停任务失败: %w", err)
			}
			if _, err := s.db.ResumePausedProjectHypothesesForConversation(
				ctx,
				projectID,
				execctx.ConversationID(ctx),
			); err != nil {
				return false, fmt.Errorf("恢复当前会话的暂停任务失败: %w", err)
			}
		}
	}
	if err := s.startBackgroundOrchestration(ctx, execution, projectID); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) auditProjectHypothesisHandoff(
	ctx context.Context,
	projectID string,
	handoff database.ProjectHypothesisHandoff,
) {
	if s == nil || s.db == nil || handoff.Count <= 0 {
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
	sources := append([]string(nil), handoff.SourceConversationIDs...)
	if len(sources) > 20 {
		sources = append(sources[:20], "…")
	}
	detail := fmt.Sprintf(
		"count=%d sources=%s targetConversation=%s runId=%s",
		handoff.Count,
		strings.Join(sources, ","),
		execctx.ConversationID(ctx),
		execctx.RunID(ctx),
	)
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := s.db.AddAuditLog(auditCtx, database.AuditLog{
		UserID:       userID,
		Username:     username,
		Action:       "project.hypothesis_handoff",
		ResourceType: "project",
		ResourceID:   projectID,
		Result:       "success",
		Detail:       detail,
	}); err != nil {
		log.Printf("agent: 记录项目任务接管审计失败 project=%s: %v", projectID, err)
	}
}

func (s *Service) projectHasOpenGoals(ctx context.Context, projectID string) bool {
	_, open := s.projectGoalStats(ctx, projectID)
	return open > 0
}

func (s *Service) projectGoalStats(ctx context.Context, projectID string) (int, int) {
	if s == nil || s.db == nil || strings.TrimSpace(projectID) == "" {
		return 0, 0
	}
	nodes, err := s.db.ListProjectGraphNodes(ctx, projectID)
	if err != nil {
		return 0, 0
	}
	total := 0
	open := 0
	for _, node := range nodes {
		if node.Kind != "goal" {
			continue
		}
		total++
		if node.Status != "met" && node.Status != "abandoned" {
			open++
		}
	}
	return total, open
}

func (s *Service) projectHasCompletedWorkerWork(ctx context.Context, projectID string) bool {
	if s == nil || s.db == nil || strings.TrimSpace(projectID) == "" {
		return false
	}
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if conversationID == "" {
		return false
	}
	items, err := s.db.ListProjectTestResults(ctx, projectID, 200)
	if err != nil {
		return false
	}
	for _, item := range items {
		if strings.TrimSpace(item.OriginConversationID) == conversationID &&
			database.IsProjectTestResultTerminal(item.Status) {
			return true
		}
	}
	return false
}

type singleStringTool struct {
	name      string
	desc      string
	param     string
	paramDesc string
	run       func(context.Context, string) (string, error)
}

func (t *singleStringTool) Info(_ context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{
		Name: t.name,
		Desc: t.desc,
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
			t.param: {
				Type:     schema.String,
				Desc:     t.paramDesc,
				Required: true,
			},
		}),
	}, nil
}

func (t *singleStringTool) InvokableRun(
	ctx context.Context,
	argumentsInJSON string,
	_ ...tool.Option,
) (string, error) {
	args := map[string]string{}
	if strings.TrimSpace(argumentsInJSON) != "" && argumentsInJSON != "null" {
		if err := json.Unmarshal([]byte(argumentsInJSON), &args); err != nil {
			return "", fmt.Errorf("解析 %s 参数失败: %w", t.name, err)
		}
	}
	value := strings.TrimSpace(args[t.param])
	if value == "" {
		return "", fmt.Errorf("%s 不能为空", t.param)
	}
	return t.run(ctx, value)
}
