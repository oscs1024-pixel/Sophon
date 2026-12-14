package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/planning"
)

const planningDecisionToolName = "project_submit_planning_decision"

const planningDecisionContractHint = `证据引用必须是 {"type":"fact|finding|...","id":"..."}，expected_evidence 必须是字符串数组`
const planningDecisionFailureLimit = 3

type planningDecisionPayload []byte

func (payload *planningDecisionPayload) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("planning_decision_json 不能为空")
	}
	if trimmed[0] == '"' {
		var encoded string
		if err := json.Unmarshal(trimmed, &encoded); err != nil {
			return err
		}
		trimmed = []byte(strings.TrimSpace(encoded))
	}
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return fmt.Errorf("planning_decision_json 不是有效 JSON")
	}
	*payload = append((*payload)[:0], trimmed...)
	return nil
}

func (s *Service) submitPlanningDecisionTool() tool.BaseTool {
	return &jsonTool{
		name: planningDecisionToolName,
		desc: "提交一轮 PlanningDecision。Planner 只描述 disposition、Goal 评估和候选方向；后端负责证据解析、去重、依赖 DAG、coverage、规划租约、版本冲突、任务创建和逐项注册结果。",
		params: map[string]*schema.ParameterInfo{
			"planning_decision_json": planningDecisionSchema(),
			"planning_brief_state_version": stringParam(
				"可选：原样复制当前 PlanningBrief.scope.state_version。用于校验决策是否基于过期态势；不要自行修改或编造。",
			),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			planningState, ok := execctx.PlanningStateFromContext(ctx)
			if !ok || planningState == nil {
				return "", fmt.Errorf("当前 Planner 缺少规划租约状态")
			}
			var request struct {
				PlanningDecisionJSON      planningDecisionPayload `json:"planning_decision_json"`
				PlanningBriefStateVersion string                  `json:"planning_brief_state_version"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return s.handlePlanningDecisionFailure(ctx, planningState, request.PlanningBriefStateVersion, err)
			}
			decision, err := decodePlanningDecision(request.PlanningDecisionJSON)
			if err != nil {
				return s.handlePlanningDecisionFailure(ctx, planningState, request.PlanningBriefStateVersion, err)
			}
			decision.Normalize()
			if err := decision.Validate(); err != nil {
				return s.handlePlanningDecisionFailure(
					ctx,
					planningState,
					request.PlanningBriefStateVersion,
					fmt.Errorf("PlanningDecision 校验失败: %w", err),
				)
			}
			if err := validatePlanningDecisionScope(ctx, decision); err != nil {
				return s.handlePlanningDecisionFailure(ctx, planningState, request.PlanningBriefStateVersion, err)
			}
			result, err := s.submitPlanningDecision(ctx, planningState, request.PlanningBriefStateVersion, decision)
			if err != nil {
				return s.handlePlanningDecisionFailure(ctx, planningState, request.PlanningBriefStateVersion, err)
			}
			planningState.ResetDecisionFailures()
			if result.CurrentVersion >= 0 {
				planningState.SetVersion(result.CurrentVersion)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return "", err
			}
			return string(encoded), nil
		},
	}
}

func (s *Service) submitPlanningDecision(
	ctx context.Context,
	planningState *execctx.PlanningState,
	briefStateVersion string,
	decision planning.PlanningDecision,
) (*planning.PlanningRegistrationResult, error) {
	_, userID, projectID, err := s.currentProject(ctx)
	if err != nil {
		return nil, err
	}
	scopeAssetID := strings.TrimSpace(currentAssetID(ctx))
	scopeKind := planning.ScopeProject
	if scopeAssetID != "" {
		scopeKind = planning.ScopeAsset
	}
	leaseScope, leaseOwner, expectedVersion := planningState.Snapshot()
	return NewPlanningRegistry(s).SubmitDecision(ctx, planning.DecisionRequest{
		UserID:         userID,
		ConversationID: execctx.ConversationID(ctx),
		Scope: planning.Scope{
			Kind:         scopeKind,
			ProjectID:    projectID,
			AssetID:      scopeAssetID,
			StateVersion: strings.TrimSpace(briefStateVersion),
			GeneratedAt:  time.Now().UTC(),
		},
		Decision: decision,
		Control: planning.RegistryControl{
			LeaseOwner:      leaseOwner,
			ScopeKey:        leaseScope,
			ExpectedVersion: expectedVersion,
			IdempotencyKey:  execctx.RunID(ctx),
		},
	})
}

func (s *Service) handlePlanningDecisionFailure(
	ctx context.Context,
	planningState *execctx.PlanningState,
	briefStateVersion string,
	cause error,
) (string, error) {
	if planningState == nil {
		return "", cause
	}
	if planningState.FallbackWaitSubmitted() {
		return marshalPlanningFallbackResult(
			"本轮已触发规划失败熔断并提交 wait，必须立即结束 Planner 本轮，不得继续提交 PlanningDecision。",
			nil,
		)
	}
	detail := fmt.Errorf("%w；%s；%s", cause, planningDecisionContractHint, s.planningEvidenceHint(ctx))
	failures := planningState.RecordDecisionFailure()
	if failures < planningDecisionFailureLimit {
		return "", detail
	}
	fallback := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionWait,
		Reasoning:     "PlanningDecision 连续提交失败达到上限，本轮停止重试并等待新的 MissionEvent 后重新规划",
		GoalAssessment: planning.GoalAssessment{
			MetGoals:   []planning.GoalAssessmentItem{},
			UnmetGoals: []string{},
		},
		CandidateDirections: []planning.CandidateDirection{},
		ClosedDirections:    []planning.ClosedDirection{},
	}
	result, err := s.submitPlanningDecision(ctx, planningState, briefStateVersion, fallback)
	if err != nil {
		return "", fmt.Errorf(
			"PlanningDecision 连续失败 %d 次，自动 wait 回退也失败: %w；最后一次错误: %v",
			failures,
			err,
			cause,
		)
	}
	planningState.MarkFallbackWaitSubmitted()
	planningState.ResetDecisionFailures()
	if result.CurrentVersion >= 0 {
		planningState.SetVersion(result.CurrentVersion)
	}
	return marshalPlanningFallbackResult(
		"PlanningDecision 连续失败达到上限，已自动提交 wait；必须立即结束 Planner 本轮。",
		result,
	)
}

func marshalPlanningFallbackResult(
	message string,
	result *planning.PlanningRegistrationResult,
) (string, error) {
	payload := map[string]interface{}{
		"status":              "wait",
		"retry_limit_reached": true,
		"message":             message,
	}
	if result != nil {
		payload["registration"] = result
		payload["status"] = result.Status
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func (s *Service) planningEvidenceHint(ctx context.Context) string {
	if s == nil || s.db == nil {
		return "当前无法读取可用证据 ID；没有真实 confirmed Fact/Finding 时，met_goals 必须为空并省略 prerequisites"
	}
	_, _, projectID, err := s.currentProject(ctx)
	if err != nil {
		return "当前无法读取可用证据 ID；没有真实 confirmed Fact/Finding 时，met_goals 必须为空并省略 prerequisites"
	}
	assetID := strings.TrimSpace(currentAssetID(ctx))
	facts, factErr := s.db.ListProjectFactsByAsset(ctx, projectID, assetID)
	findings, _, findingErr := s.db.ListVulnerabilitiesFiltered(ctx, database.VulnerabilityFilter{
		ProjectID: projectID,
		AssetID:   assetID,
		Limit:     20,
	})
	refs := make([]string, 0, 12)
	seen := make(map[string]bool)
	if factErr == nil {
		for _, fact := range facts {
			if database.ProjectFactLifecycleStatus(fact) != database.ProjectFactLifecycleConfirmed {
				continue
			}
			ref := "fact:" + fact.ID
			if !seen[ref] {
				seen[ref] = true
				refs = append(refs, ref)
			}
			if len(refs) >= 8 {
				break
			}
		}
	}
	if findingErr == nil {
		for _, finding := range findings {
			confirmed := strings.EqualFold(strings.TrimSpace(finding.Status), "confirmed") ||
				strings.EqualFold(strings.TrimSpace(finding.VerificationState), "verified") ||
				strings.EqualFold(strings.TrimSpace(finding.VerificationState), "exploitable")
			if !confirmed {
				continue
			}
			ref := "finding:" + finding.ID
			if !seen[ref] {
				seen[ref] = true
				refs = append(refs, ref)
			}
			if len(refs) >= 12 {
				break
			}
		}
	}
	if len(refs) == 0 {
		return "当前资产范围没有可用的 confirmed Fact/Finding；met_goals 必须为空，candidate.evidence_refs 和 prerequisites 必须省略"
	}
	return "当前可用证据 ID 只能从以下列表原样选择: " + strings.Join(refs, ", ") +
		"；禁止使用 Intent、Hypothesis、资产 ID 或自行编造的证据 ID"
}

func validatePlanningDecisionScope(ctx context.Context, decision planning.PlanningDecision) error {
	scopeAssetID := strings.TrimSpace(currentAssetID(ctx))
	if scopeAssetID == "" {
		return nil
	}
	for index, candidate := range decision.CandidateDirections {
		candidateAssetID := strings.TrimSpace(candidate.AssetID)
		if candidateAssetID != "" && candidateAssetID != scopeAssetID {
			return fmt.Errorf(
				"candidate_directions[%d].asset_id 必须等于当前 PlanningBrief.asset_context.id=%s，不能规划其他活动资产",
				index,
				scopeAssetID,
			)
		}
	}
	for index, direction := range decision.ClosedDirections {
		directionAssetID := strings.TrimSpace(direction.AssetID)
		if directionAssetID != "" && directionAssetID != scopeAssetID {
			return fmt.Errorf(
				"closed_directions[%d].asset_id 必须等于当前 PlanningBrief.asset_context.id=%s",
				index,
				scopeAssetID,
			)
		}
	}
	return nil
}

func decodePlanningDecision(payload planningDecisionPayload) (planning.PlanningDecision, error) {
	var decision planning.PlanningDecision
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decision); err != nil {
		return decision, fmt.Errorf(
			"planning_decision_json 解析失败: %w；%s",
			err,
			planningDecisionContractHint,
		)
	}
	return decision, nil
}

func planningDecisionSchema() *schema.ParameterInfo {
	return &schema.ParameterInfo{
		Type:     schema.Object,
		Required: true,
		Desc:     "PlanningDecision 对象。字段名必须与 Schema 完全一致；不要提交额外字段。",
		SubParams: map[string]*schema.ParameterInfo{
			"schema_version": integerParam("固定为 1；省略时后端自动补齐"),
			"disposition": stringEnumParam(
				"本轮决策类型",
				[]string{"explore", "deepen", "pivot", "wait", "stop", "complete"},
				true,
			),
			"reasoning": stringParam("基于当前证据的方向判断", true),
			"goal_assessment": {
				Type:     schema.Object,
				Required: true,
				SubParams: map[string]*schema.ParameterInfo{
					"met_goals": {
						Type: schema.Array,
						ElemInfo: &schema.ParameterInfo{
							Type: schema.Object,
							SubParams: map[string]*schema.ParameterInfo{
								"goal_id": stringParam("已证明的 Goal ID", true),
								"evidence_refs": planningReferenceArraySchema(
									"confirmed Fact/Finding 引用",
									true,
									"fact",
									"finding",
								),
								"reason": stringParam("证据如何证明该 Goal", true),
							},
						},
					},
					"unmet_goals": stringArrayParam("尚未完成的 Goal ID 列表"),
				},
			},
			"candidate_directions": {
				Type:     schema.Array,
				Required: true,
				ElemInfo: planningCandidateDirectionSchema(),
			},
			"closed_directions": {
				Type: schema.Array,
				ElemInfo: &schema.ParameterInfo{
					Type: schema.Object,
					SubParams: map[string]*schema.ParameterInfo{
						"asset_id":      stringParam("方向所属资产 ID"),
						"direction":     stringParam("关闭的方向", true),
						"reason":        stringParam("关闭原因", true),
						"evidence_refs": planningReferenceArraySchema("关闭依据引用", true),
						"confidence":    &schema.ParameterInfo{Type: schema.Integer, Desc: "关闭置信度，60-100", Required: true},
					},
				},
			},
		},
	}
}

func planningCandidateDirectionSchema() *schema.ParameterInfo {
	return &schema.ParameterInfo{
		Type: schema.Object,
		SubParams: map[string]*schema.ParameterInfo{
			"local_key":     stringParam("本次 Decision 内唯一方向名", true),
			"asset_id":      stringParam("方向所属资产 ID"),
			"objective":     stringParam("一句话说明要改变哪个安全结论", true),
			"why_now":       stringParam("为什么现在值得做", true),
			"evidence_refs": planningReferenceArraySchema("已有 Fact/Finding/其他引用", false),
			"expected_evidence": &schema.ParameterInfo{
				Type:     schema.Array,
				ElemInfo: &schema.ParameterInfo{Type: schema.String},
				Desc:     "成功或否定时必须看到的证据，字符串数组",
				Required: true,
			},
			"success_condition": stringParam("明确成功条件", true),
			"stop_condition":    stringParam("明确停止条件", true),
			"prerequisites":     planningPrerequisiteArraySchema(),
			"test_surface":      planningTestSurfaceSchema(),
			"analysis_phase":    stringEnumParam("可选审计阶段", []string{"inventory", "mapping", "analysis", "verification"}),
			"priority":          &schema.ParameterInfo{Type: schema.Integer, Desc: "0-100，方向价值", Required: true},
			"required":          &schema.ParameterInfo{Type: schema.Boolean, Desc: "是否属于 Goal 必需覆盖"},
			"auto_followup":     &schema.ParameterInfo{Type: schema.Boolean, Desc: "是否在资产收尾时保留后续"},
		},
	}
}

func planningReferenceArraySchema(desc string, required bool, allowedTypes ...string) *schema.ParameterInfo {
	if len(allowedTypes) == 0 {
		allowedTypes = []string{
			"fact", "finding", "intent", "hypothesis", "goal", "artifact", "tool", "conversation",
		}
	}
	return &schema.ParameterInfo{
		Type:     schema.Array,
		Desc:     desc,
		Required: required,
		ElemInfo: &schema.ParameterInfo{
			Type: schema.Object,
			SubParams: map[string]*schema.ParameterInfo{
				"type": stringEnumParam(
					"引用类型",
					allowedTypes,
					true,
				),
				"id": stringParam("引用对象 ID", true),
			},
		},
	}
}

func planningPrerequisiteArraySchema() *schema.ParameterInfo {
	return &schema.ParameterInfo{
		Type: schema.Array,
		ElemInfo: &schema.ParameterInfo{
			Type: schema.Object,
			SubParams: map[string]*schema.ParameterInfo{
				"kind": stringEnumParam(
					"前置类型",
					[]string{"evidence", "direction"},
					true,
				),
				"ref":         stringParam("证据引用 ID 或本次 Decision 中的 local_key", true),
				"description": stringParam("可选说明"),
			},
		},
	}
}

func planningTestSurfaceSchema() *schema.ParameterInfo {
	return &schema.ParameterInfo{
		Type: schema.Object,
		SubParams: map[string]*schema.ParameterInfo{
			"endpoint":       stringParam("目标入口"),
			"method":         stringParam("HTTP 方法或等价操作"),
			"parameter":      stringParam("参数或输入位置"),
			"auth_context":   stringParam("认证上下文"),
			"test_case":      stringParam("具体测试条件", true),
			"test_dimension": stringParam("测试维度", true),
		},
	}
}
