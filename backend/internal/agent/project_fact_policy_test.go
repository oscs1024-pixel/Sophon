package agent

import (
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestNormalizeProjectFactKey(t *testing.T) {
	cases := []struct {
		raw        string
		factType   string
		memoryKind string
		want       string
	}{
		{"target/primary_domain", "general", "", "target/primary-domain"},
		{"docs.qq.com-开放重定向外域参数被WAF501拦截(20261023)", "recon", "", "target/docs.qq.com-开放重定向外域参数被waf501拦截"},
		{"admin:123456", "credential", "credential", "auth/admin:123456"},
		{"service-status-a", "general", "", "infra/service-status-a"},
		{"admin_panel", "general", "", "infra/admin-panel"},
	}
	for _, item := range cases {
		got, err := normalizeProjectFactKey(item.raw, item.factType, item.memoryKind)
		if err != nil {
			t.Fatalf("normalizeProjectFactKey(%q) 失败: %v", item.raw, err)
		}
		if got != item.want {
			t.Fatalf("normalizeProjectFactKey(%q) = %q, want %q", item.raw, got, item.want)
		}
	}
	if _, err := normalizeProjectFactKey("unknown/category", "general", ""); err == nil {
		t.Fatalf("非法分类应返回错误")
	}
	if _, err := normalizeProjectFactKey("finding/sqli", "general", ""); err == nil {
		t.Fatalf("finding/ 事实分类应被拒绝")
	}
	for _, raw := range []string{"qq.com", "example.com"} {
		got, err := normalizeProjectFactKey(raw, "general", "")
		if err != nil || !strings.HasPrefix(got, "target/") {
			t.Fatalf("域名事实应使用通用规则，key=%q err=%v", got, err)
		}
	}
}

func TestRecordFactRejectsTestResultAndFinding(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"key": "target/test", "summary": "测试结果", "fact_type": "test_result",
	}); err == nil {
		t.Fatalf("test_result 事实应被拒绝")
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"key": "finding/sqli", "summary": "漏洞结果", "fact_type": "finding",
	}); err == nil {
		t.Fatalf("finding 事实应被拒绝")
	}
}

func TestRecordFactKeepsExistingLegacyKeyAndCanonicalizesNewKeys(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID:         "legacy-fact",
		ProjectID:  "project-tools",
		FactType:   "general",
		Key:        "legacy_status",
		Summary:    "旧事实",
		Body:       "旧事实正文",
		Evidence:   "旧事实证据",
		Confidence: 80,
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"key":       "legacy_status",
		"summary":   "更新旧事实",
		"body":      "更新后的正文",
		"evidence":  "更新后的证据",
		"fact_type": "general",
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := service.db.GetProjectFactByKey(ctx, "project-tools", "", "legacy_status")
	if err != nil || legacy == nil || legacy.Summary != "更新旧事实" {
		t.Fatalf("旧 key 更新未保留原 key: %+v err=%v", legacy, err)
	}
	if canonical, err := service.db.GetProjectFactByKey(
		ctx,
		"project-tools",
		"",
		"note/legacy-status",
	); err != nil || canonical != nil {
		t.Fatalf("旧 key 更新不应另建规范化副本: %+v err=%v", canonical, err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"key":       "new_status",
		"summary":   "新事实",
		"body":      "新事实正文",
		"evidence":  "新事实证据",
		"fact_type": "general",
	}); err != nil {
		t.Fatal(err)
	}
	canonical, err := service.db.GetProjectFactByKey(ctx, "project-tools", "", "note/new-status")
	if err != nil || canonical == nil {
		t.Fatalf("新事实应使用 category/slug key: %+v err=%v", canonical, err)
	}
}

func TestAuditDependencyNormalizationKeepsExistingLegacyProducer(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ID:             "legacy-producer",
		ProjectID:      "project-tools",
		Dimension:      "legacy",
		Technique:      "test",
		Status:         "untested",
		ExecutionState: database.ProjectExecutionOpen,
		Produces:       []string{"service-status-a"},
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := service.normalizeAuditFactKeys(
		ctx,
		"project-tools",
		"",
		[]string{"service-status-a"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy) != 1 || legacy[0] != "project:service-status-a" {
		t.Fatalf("已有旧生产者时应保留旧 key: %+v", legacy)
	}
	canonical, err := service.normalizeAuditFactKeys(
		ctx,
		"project-tools",
		"",
		[]string{"new_status"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(canonical) != 1 || canonical[0] != "project:note/new-status" {
		t.Fatalf("新依赖应使用规范化 key: %+v", canonical)
	}
}
