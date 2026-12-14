package agent

import (
	"context"
	"fmt"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// dynamicToolCallingModel resolves the current role model for every request.
// Existing agent graphs stay usable after settings hot reload without retaining
// a stale model or key pool.
type dynamicToolCallingModel struct {
	service    *Service
	role       string
	tools      []*schema.ToolInfo
	toolsBound bool
}

func (s *Service) dynamicModelForRole(role string) model.ToolCallingChatModel {
	if s == nil {
		return nil
	}
	return &dynamicToolCallingModel{
		service: s,
		role:    normalizeRoleModelKind(role),
	}
}

func (m *dynamicToolCallingModel) resolve() (model.ToolCallingChatModel, error) {
	if m == nil || m.service == nil {
		return nil, fmt.Errorf("模型服务不可用")
	}
	current := m.service.modelForRole(m.role)
	if current == nil {
		return nil, fmt.Errorf("当前 %s 模型未配置", m.role)
	}
	if !m.toolsBound {
		return current, nil
	}
	bound, err := current.WithTools(append([]*schema.ToolInfo(nil), m.tools...))
	if err != nil {
		return nil, err
	}
	if bound == nil {
		return nil, fmt.Errorf("当前 %s 模型不支持工具绑定", m.role)
	}
	return bound, nil
}

func (m *dynamicToolCallingModel) WithTools(
	tools []*schema.ToolInfo,
) (model.ToolCallingChatModel, error) {
	return &dynamicToolCallingModel{
		service:    m.service,
		role:       m.role,
		tools:      append([]*schema.ToolInfo(nil), tools...),
		toolsBound: true,
	}, nil
}

func (m *dynamicToolCallingModel) Generate(
	ctx context.Context,
	input []*schema.Message,
	opts ...model.Option,
) (*schema.Message, error) {
	current, err := m.resolve()
	if err != nil {
		return nil, err
	}
	return current.Generate(ctx, input, opts...)
}

func (m *dynamicToolCallingModel) Stream(
	ctx context.Context,
	input []*schema.Message,
	opts ...model.Option,
) (*schema.StreamReader[*schema.Message], error) {
	current, err := m.resolve()
	if err != nil {
		return nil, err
	}
	return current.Stream(ctx, input, opts...)
}
