package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"sophon/internal/execctx"
)

const plannerAddIntentsToolName = "planner_add_intents"

type plannerBatchIntent struct {
	Summary          string   `json:"summary"`
	AssetID          string   `json:"asset_id"`
	ParentIntentID   string   `json:"parent_intent_id"`
	GoalID           string   `json:"goal_id"`
	SourceFactID     string   `json:"source_fact_id"`
	SourceFindingID  string   `json:"source_finding_id"`
	SuccessCriteria  string   `json:"success_criteria"`
	ExpectedEvidence string   `json:"expected_evidence"`
	AnalysisPhase    string   `json:"analysis_phase"`
	Requires         []string `json:"requires"`
	Produces         []string `json:"produces"`
	Priority         flexInt  `json:"priority"`
}

func (s *Service) plannerAddIntentsTool() tool.BaseTool {
	return &jsonTool{
		name: plannerAddIntentsToolName,
		desc: "Planner 专用：一次提交本轮筛出的 1-4 条新探索方向。只创建未覆盖的新方向，不重复 open/running/recent 意图；Web 资产最多 1 条。后端负责资产范围、去重、DAG、Work Profile、审计和 Hypothesis 注册。",
		params: map[string]*schema.ParameterInfo{
			"intents": {
				Type:     schema.Array,
				Required: true,
				Desc:     "本轮新增方向；Web 最多 1 条，源码/二进制/项目级最多 4 条",
				ElemInfo: &schema.ParameterInfo{
					Type: schema.Object,
					SubParams: map[string]*schema.ParameterInfo{
						"summary":           stringParam("一句话说明测试目标、做什么、为什么", true),
						"asset_id":          stringParam("目标资产 ID；资产级规划省略时默认当前资产"),
						"parent_intent_id":  stringParam("可选：派生自哪条已有意图"),
						"goal_id":           stringParam("可选：服务哪个 Goal"),
						"source_fact_id":    stringParam("可选：真实 confirmed Fact ID"),
						"source_finding_id": stringParam("可选：真实 Finding ID"),
						"success_criteria":  stringParam("成功或否定的判定条件"),
						"expected_evidence": stringParam("预期证据"),
						"analysis_phase": stringEnumParam(
							"源码/二进制审计阶段",
							[]string{"inventory", "mapping", "analysis", "verification"},
						),
						"requires": stringArrayParam("依赖 Fact key"),
						"produces": stringArrayParam("预期产出的 Fact key"),
						"priority": integerParam("0-100，默认 70"),
					},
				},
			},
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				Intents []plannerBatchIntent `json:"intents"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			if len(request.Intents) == 0 || len(request.Intents) > 4 {
				return "", fmt.Errorf("intents 数量必须为 1-4")
			}
			currentAsset := strings.TrimSpace(currentAssetID(ctx))
			if currentAsset != "" {
				asset, err := s.db.GetAsset(ctx, currentAsset, execctx.UserID(ctx))
				if err != nil {
					return "", err
				}
				if asset != nil && isWebAssetKind(asset.Kind) && len(request.Intents) > 1 {
					return "", fmt.Errorf("单个 Web 资产每轮只能新增 1 条意图")
				}
			}
			inner, ok := s.addIntentTool().(tool.InvokableTool)
			if !ok {
				return "", fmt.Errorf("project_add_intent 工具不可调用")
			}
			results := make([]map[string]interface{}, 0, len(request.Intents))
			errorsByIndex := map[string]string{}
			created := 0
			for index, item := range request.Intents {
				summary := strings.TrimSpace(item.Summary)
				if summary == "" {
					errorsByIndex[fmt.Sprint(index)] = "summary 不能为空"
					continue
				}
				assetID := strings.TrimSpace(item.AssetID)
				if currentAsset != "" && assetID != "" && assetID != currentAsset {
					errorsByIndex[fmt.Sprint(index)] = "asset_id 必须等于当前资产"
					continue
				}
				if assetID == "" {
					assetID = currentAsset
				}
				criteria := strings.TrimSpace(item.SuccessCriteria)
				if expected := strings.TrimSpace(item.ExpectedEvidence); expected != "" {
					if criteria != "" {
						criteria += "；"
					}
					criteria += "预期证据：" + expected
				}
				args := map[string]interface{}{
					"title":             summary,
					"detail":            summary,
					"asset_id":          assetID,
					"parent_intent_id":  strings.TrimSpace(item.ParentIntentID),
					"goal_id":           strings.TrimSpace(item.GoalID),
					"source_fact_id":    strings.TrimSpace(item.SourceFactID),
					"source_finding_id": strings.TrimSpace(item.SourceFindingID),
					"success_criteria":  criteria,
					"analysis_phase":    strings.TrimSpace(item.AnalysisPhase),
					"requires":          item.Requires,
					"produces":          item.Produces,
					"priority":          int(item.Priority),
				}
				encoded, err := json.Marshal(args)
				if err != nil {
					return "", err
				}
				result, err := inner.InvokableRun(ctx, string(encoded))
				if err != nil {
					errorsByIndex[fmt.Sprint(index)] = err.Error()
					continue
				}
				created++
				results = append(results, map[string]interface{}{
					"index":  index,
					"result": result,
				})
			}
			payload := map[string]interface{}{
				"created": created,
				"failed":  len(request.Intents) - created,
				"results": results,
			}
			if len(errorsByIndex) > 0 {
				payload["errors"] = errorsByIndex
			}
			encoded, err := json.Marshal(payload)
			if err != nil {
				return "", err
			}
			return string(encoded), nil
		},
	}
}

func isWebAssetKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "url", "domain", "ip", "host":
		return true
	default:
		return false
	}
}
