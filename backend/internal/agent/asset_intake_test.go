package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestAssetIntakeNormalizesDedupQueuesAndStartsTriageOnly(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	projectCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handle := newBackgroundOrchestration(cancel)
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conversation-asset-intake": handle,
	}

	result, err := service.IngestProjectAssets(
		ctx,
		"user-1",
		"project-tools",
		[]AssetIntakeInput{
			{Name: "主站", Kind: "url", Value: "https://a.com", Source: database.AssetSourceManual},
			{Name: "默认端口", Kind: "url", Value: "https://a.com:443", Source: database.AssetSourceManual},
			{Name: "HTTP", Kind: "url", Value: "http://a.com", Source: database.AssetSourceManual},
		},
	)
	if err != nil {
		t.Fatalf("资产摄入失败: %v", err)
	}
	if result.Created != 2 || result.Duplicate != 1 || len(result.Assets) != 2 {
		t.Fatalf("归一化去重结果错误: %+v", result)
	}
	work, err := service.db.ListProjectAssetWork(ctx, "project-tools", "user-1")
	if err != nil || len(work) != 2 {
		t.Fatalf("资产工作队列未同步: %+v err=%v", work, err)
	}
	for _, item := range work {
		if item.AssetKind != "url" ||
			item.WorkState != database.AssetWorkBlocked ||
			item.StateReason != "等待 HTTP 探测完成" {
			t.Fatalf("HTTP 探测前资产应保持独立等待状态: %+v", item)
		}
	}
	if projectCtx.Err() != nil {
		t.Fatal("测试上下文异常")
	}
	select {
	case <-handle.plannerChannel():
		t.Fatal("HTTP Triage 完成前不应唤醒 Planner")
	default:
	}
	select {
	case <-handle.workerChannel():
		t.Fatal("HTTP Triage 完成前不应唤醒 Worker")
	default:
	}
	select {
	case <-service.assetTriageWakeChannel():
	case <-time.After(time.Second):
		t.Fatal("资产摄入后未唤醒 HTTP Triage")
	}
}

func TestAssetIntakeReauthorizesExistingManualAssetAndWakesTriage(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	if _, err := service.db.ExecContext(
		ctx,
		`UPDATE projects SET scope = ? WHERE id = ?`,
		"allowed.example",
		"project-tools",
	); err != nil {
		t.Fatalf("更新项目范围失败: %v", err)
	}
	now := time.Now().UTC()
	asset := database.Asset{
		ID:            "asset-explicit-outside-scope",
		ProjectID:     "project-tools",
		OwnerUserID:   "user-1",
		Name:          "用户明确目标",
		Kind:          "domain",
		Value:         "outside.example.net",
		Status:        "active",
		Source:        database.AssetSourceManual,
		QualityStatus: database.AssetQualityValid,
		Criticality:   "medium",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := service.db.CreateAsset(ctx, asset); err != nil {
		t.Fatalf("创建已有资产失败: %v", err)
	}
	result, err := service.IngestProjectAssets(
		ctx,
		"user-1",
		"project-tools",
		[]AssetIntakeInput{{
			Name:   asset.Name,
			Kind:   asset.Kind,
			Value:  asset.Value,
			Status: "active",
			Source: database.AssetSourceManual,
		}},
	)
	if err != nil {
		t.Fatalf("重复摄入手工资产失败: %v", err)
	}
	if result.Created != 0 || result.Duplicate != 1 {
		t.Fatalf("重复资产统计错误: %+v", result)
	}
	work, err := service.db.GetProjectAssetWork(ctx, "project-tools", "user-1", asset.ID)
	if err != nil || work == nil {
		t.Fatalf("读取资产工作项失败: %+v err=%v", work, err)
	}
	if work.AuthorizationState != database.AssetAuthorizationAuthorized ||
		work.WorkState != database.AssetWorkBlocked ||
		work.StateReason != "等待 HTTP 探测完成" {
		t.Fatalf("已有手工资产应重新授权并等待 Triage: %+v", work)
	}
	select {
	case <-service.assetTriageWakeChannel():
	case <-time.After(time.Second):
		t.Fatal("已有手工资产重新授权后未唤醒 HTTP Triage")
	}
}

func TestNotifyPlannerForReadyAssetsWakesOnceAndCoalesces(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	projectCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handle := newBackgroundOrchestration(cancel)
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conversation-ready-assets": handle,
	}
	now := time.Now().UTC()
	createAsset := func(id, value string) {
		t.Helper()
		if err := service.db.CreateAsset(ctx, database.Asset{
			ID:            id,
			ProjectID:     "project-tools",
			OwnerUserID:   "user-1",
			Name:          value,
			Kind:          "url",
			Value:         value,
			Status:        "active",
			Source:        database.AssetSourceManual,
			QualityStatus: database.AssetQualityValid,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	saveProfile := func(assetID, value, title, bodyHash string, state string) {
		t.Helper()
		probeError := ""
		if state == database.AssetHTTPProbeFailed {
			probeError = "probe failed"
		}
		if _, err := service.db.UpsertAssetHTTPProfile(ctx, database.AssetHTTPProfile{
			ProjectID:   "project-tools",
			AssetID:     assetID,
			OwnerUserID: "user-1",
			InputURL:    value,
			FinalURL:    value,
			IP:          "192.0.2.10",
			IPVerified:  true,
			Port:        443,
			StatusCode:  200,
			Title:       title,
			BodyLength:  int64(len(bodyHash)),
			BodyHash:    bodyHash,
			ProbeState:  state,
			ProbeError:  probeError,
			ProbedAt:    now,
		}); err != nil {
			t.Fatalf("写入 HTTP 画像失败: %v", err)
		}
		if _, err := service.db.FinalizeProjectAssetHTTPPortfolio(
			ctx,
			"project-tools",
			"user-1",
		); err != nil {
			t.Fatalf("收敛资产组合失败: %v", err)
		}
	}

	createAsset("asset-ready-failed", "https://failed.ready.example")
	saveProfile(
		"asset-ready-failed",
		"https://failed.ready.example",
		"",
		"",
		database.AssetHTTPProbeFailed,
	)
	service.notifyPlannerForReadyAssets(ctx, "project-tools", "user-1")
	select {
	case <-handle.plannerChannel():
		t.Fatal("探测失败资产不应唤醒 Planner")
	case <-handle.workerChannel():
		t.Fatal("探测失败资产不应唤醒 Worker")
	default:
	}

	createAsset("asset-ready-one", "https://one.ready.example")
	saveProfile(
		"asset-ready-one",
		"https://one.ready.example",
		"one ready",
		"one-ready-body",
		database.AssetHTTPProbeReady,
	)
	service.notifyPlannerForReadyAssets(ctx, "project-tools", "user-1")
	select {
	case <-handle.plannerChannel():
	case <-time.After(time.Second):
		t.Fatal("首个就绪代表资产未唤醒 Planner")
	}
	select {
	case <-handle.workerChannel():
	case <-time.After(time.Second):
		t.Fatal("首个就绪代表资产未唤醒 Worker")
	}

	service.notifyPlannerForReadyAssets(ctx, "project-tools", "user-1")
	select {
	case <-handle.plannerChannel():
		t.Fatal("同一就绪集合不应重复唤醒 Planner")
	default:
	}

	createAsset("asset-ready-two", "https://two.ready.example")
	saveProfile(
		"asset-ready-two",
		"https://two.ready.example",
		"two ready",
		"two-ready-body",
		database.AssetHTTPProbeReady,
	)
	service.notifyPlannerForReadyAssets(ctx, "project-tools", "user-1")
	select {
	case <-handle.plannerChannel():
		t.Fatal("30 秒内的新增就绪资产应合并唤醒")
	case <-handle.workerChannel():
		t.Fatal("30 秒内的新增就绪资产应合并 Worker 唤醒")
	default:
	}
	service.assetReadyWakeMu.Lock()
	timer := service.assetReadyWakeTimer["project-tools"]
	service.assetReadyWakeMu.Unlock()
	if timer == nil {
		t.Fatal("合并窗口内应安排一次延迟唤醒")
	}
	t.Cleanup(func() {
		timer.Stop()
	})
	if projectCtx.Err() != nil {
		t.Fatal("测试上下文异常")
	}
}

func TestAutomaticTriageWakesPlannerAfterReadyPortfolio(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><head><title>Ready Asset</title></head><body>ok</body></html>"))
	}))
	defer server.Close()
	now := time.Now().UTC()
	asset := database.Asset{
		ID:            "asset-auto-triage-ready",
		ProjectID:     "project-tools",
		OwnerUserID:   "user-1",
		Name:          "自动 Triage 就绪",
		Kind:          "url",
		Value:         server.URL,
		Status:        "active",
		Source:        database.AssetSourceManual,
		QualityStatus: database.AssetQualityValid,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := service.db.CreateAsset(ctx, asset); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	projectCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handle := newBackgroundOrchestration(cancel)
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conversation-auto-triage": handle,
	}
	select {
	case <-handle.plannerChannel():
		t.Fatal("Triage 开始前不应唤醒 Planner")
	default:
	}
	if err := service.runAssetHTTPTriageBatch(ctx, "project-tools", []database.Asset{asset}); err != nil {
		t.Fatalf("自动 Triage 失败: %v", err)
	}
	select {
	case <-handle.plannerChannel():
	case <-time.After(time.Second):
		t.Fatal("代表资产就绪后未唤醒 Planner")
	}
	select {
	case <-handle.workerChannel():
	case <-time.After(time.Second):
		t.Fatal("代表资产就绪后未唤醒 Worker")
	}
	if projectCtx.Err() != nil {
		t.Fatal("测试上下文异常")
	}
}

func TestWakeProjectOrchestrationsIgnoresOtherProjects(t *testing.T) {
	service := &Service{}
	firstCancel := func() {}
	secondCancel := func() {}
	first := newBackgroundOrchestration(firstCancel)
	first.projectID = "project-a"
	second := newBackgroundOrchestration(secondCancel)
	second.projectID = "project-b"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conversation-a": first,
		"conversation-b": second,
	}
	if count := service.WakeProjectOrchestrations("project-a"); count != 1 {
		t.Fatalf("项目唤醒数量错误: %d", count)
	}
	select {
	case <-first.plannerChannel():
	case <-time.After(time.Second):
		t.Fatal("匹配项目未被唤醒")
	}
	select {
	case <-second.plannerChannel():
		t.Fatal("其他项目不应被唤醒")
	default:
	}
}

func TestEnsureMissionTargetAssetsNormalizesChatTargets(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	service.ensureMissionTargetAssets(ctx, "user-1", "project-tools", []string{
		"https://chat.example.com/login",
		"10.8.0.61",
		"domain.example.com",
		"10.0.0.0/24",
		"*.wild.example.com",
	})
	assets, err := service.db.ListProjectAssets(ctx, "project-tools", "user-1")
	if err != nil {
		t.Fatalf("读取资产失败: %v", err)
	}
	if len(assets) != 3 {
		t.Fatalf("对话目标资产数量错误: %+v", assets)
	}
	kinds := map[string]bool{}
	for _, asset := range assets {
		kinds[asset.Kind] = true
		if asset.Source != database.AssetSourceManual || asset.Status != "active" {
			t.Fatalf("对话目标资产来源或状态错误: %+v", asset)
		}
	}
	if !kinds["url"] || !kinds["ip"] || !kinds["domain"] {
		t.Fatalf("对话目标类型未正确识别: %+v", assets)
	}
}
