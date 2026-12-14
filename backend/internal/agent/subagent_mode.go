package agent

import (
	"context"
	"strings"

	"sophon/internal/execctx"
)

// 子 Agent 能力模式。模式只收紧角色和工具边界，安全拦截统一由拦截设置判定。
const (
	subagentModeReadOnly  = "read_only"
	subagentModeReadWrite = "read_write"
	subagentModeExecute   = "execute"
	subagentModeAll       = "all"
)

// subagentModeHelp 用于工具描述，保持与 normalizeSubagentMode 的取值一致。
const subagentModeHelp = "read_only=只读；read_write=可写工作区与写回事实/漏洞；execute=可主动测试，安全拦截由拦截设置判定；all=继承主 Agent 全部能力（默认）"

func normalizeSubagentMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "default":
		return subagentModeAll
	case subagentModeReadOnly, "readonly", "read-only", "只读":
		return subagentModeReadOnly
	case subagentModeReadWrite, "readwrite", "read-write", "可写":
		return subagentModeReadWrite
	case subagentModeExecute, "exec", "主动执行", "主动测试":
		return subagentModeExecute
	case subagentModeAll, "full", "完整":
		return subagentModeAll
	default:
		return ""
	}
}

// newSubagentID 生成子 Agent 标识，同时用作其独立工作区目录名。
func newSubagentID() string {
	id := randomID()
	if len(id) > 12 {
		id = id[:12]
	}
	return "sub-" + id
}

// parseSubagentMCPScope 解析 MCP 继承策略：空表示继承全部，
// 支持 none / all / 服务名 / 工具名 / server__tool，多个取值用逗号或空格分隔。
func parseSubagentMCPScope(value string) []string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
	})
	scope := make([]string, 0, len(parts))
	for _, part := range parts {
		if item := strings.TrimSpace(part); item != "" {
			scope = append(scope, item)
		}
	}
	return scope
}

// subagentModeGuidance 把能力模式写进子 Agent 提示词，让模型知道被拒绝的边界，
// 真正的权限判定仍然由 subagentToolDecision 在工具执行前完成。
func (s *Service) subagentModeGuidance(ctx context.Context) string {
	info, ok := execctx.Subagent(ctx)
	if !ok {
		return ""
	}
	roleID := SystemDeepPathWorkerID
	if strings.EqualFold(strings.TrimSpace(info.Kind), "planner") {
		roleID = SystemDeepPathPlannerID
	}
	prompt, err := s.systemAgentRuntimePrompt(ctx, roleID, normalizeSubagentMode(info.Mode))
	if err == nil && strings.TrimSpace(prompt) != "" {
		return "\n\n" + prompt
	}
	switch normalizeSubagentMode(info.Mode) {
	case subagentModeReadOnly:
		return "\n\n【系统配置错误】当前子 Agent 缺少 read_only 运行时 Prompt，平台拒绝执行主动测试；请检查 roles/system。"
	case subagentModeReadWrite:
		return "\n\n【系统配置错误】当前子 Agent 缺少 read_write 运行时 Prompt；请检查 roles/system。"
	case subagentModeExecute:
		return "\n\n【系统配置错误】当前子 Agent 缺少 execute 运行时 Prompt，平台拒绝执行主动测试；请检查 roles/system。"
	default:
		return ""
	}
}

// projectMutatingTool 判断内置项目工具是否会修改项目数据。
// 只读模式据此拒绝写回，写回类工具在其他模式中允许使用（凭证与证据必须落库）。
