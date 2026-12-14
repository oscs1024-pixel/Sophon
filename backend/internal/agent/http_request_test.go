package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	fingerprintpkg "sophon/internal/fingerprint"

	"github.com/cloudwego/eino/components/tool"
)

func TestHTTPRequestToolWritesCompactHTTPProfile(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	asset := database.Asset{
		ID: "asset-http-request", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "HTTP 目标", Kind: "url", Value: "https://a.com",
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}
	fingerprintService, err := fingerprintpkg.New(filepath.Join(t.TempDir(), "fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fingerprintService.Upsert(fingerprintpkg.Definition{
		Name: "HTTP-Test-Product", Rules: []string{`header="X-Some-Product"`},
		Enabled: true, Priority: 80, Category: "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := fingerprintService.Upsert(fingerprintpkg.Definition{
		Name: "Cookie-Header-Product", Rules: []string{`header="Set-Cookie: session=secret"`},
		Enabled: true, Priority: 70, Category: "test",
	}); err != nil {
		t.Fatal(err)
	}
	service.SetFingerprintService(fingerprintService)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/final?token=secret", http.StatusFound)
		case "/favicon.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x01})
		case "/final":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "nginx")
			w.Header().Set("X-Some-Product", "yes")
			w.Header().Set("Set-Cookie", "session=secret; Path=/; HttpOnly")
			_, _ = fmt.Fprint(w, `<html><head><title>HTTP 测试</title></head><body>Powered by Some Product secret body</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	asset.Value = server.URL + "/"
	if err := service.db.CreateAsset(context.Background(), asset); err != nil {
		t.Fatal(err)
	}

	httpTool := findSubAgentTool(t, []tool.BaseTool{service.httpRequestTool()}, httpRequestToolName)
	output, err := httpTool.InvokableRun(ctx, `{
		"asset_ids":["asset-http-request"],
		"include_screenshot":false
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "token=secret") ||
		strings.Contains(output, "Set-Cookie") ||
		strings.Contains(output, "raw_header") {
		t.Fatalf("Agent 输出泄露响应 Header 或重定向敏感参数: %s", output)
	}
	var payload httpRequestBatchResult
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatalf("解析 http_request 输出失败: %v\n%s", err, output)
	}
	if len(payload.Results) != 1 ||
		payload.Results[0].Title != "HTTP 测试" ||
		payload.Results[0].Method != "GET" ||
		payload.Results[0].StatusCode != 200 ||
		payload.Results[0].BodyLength <= 0 ||
		!strings.Contains(payload.Results[0].ResponseBody, "secret body") ||
		len(payload.Results[0].RedirectChain) < 2 ||
		len(payload.Results[0].Fingerprints) != 2 ||
		payload.Results[0].FingerprintCount != 2 ||
		payload.Results[0].Fingerprints[0].Name != "HTTP-Test-Product" ||
		payload.Results[0].Fingerprints[1].Name != "Cookie-Header-Product" {
		t.Fatalf("http_request 精简结果错误: %+v", payload)
	}
	profile, err := service.db.GetAssetHTTPProfile(context.Background(), "project-tools", asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if profile.StatusCode != 200 || profile.Title != "http 测试" ||
		profile.BodyLength <= 0 || profile.BodyHash == "" {
		t.Fatalf("HTTP Profile 写回错误: %+v", profile)
	}
	observations, total, err := service.db.ListLatestHTTPObservations(context.Background(), database.HTTPObservationFilter{
		OwnerUserID: asset.OwnerUserID,
		ProjectID:   asset.ProjectID,
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(observations) != 1 {
		t.Fatalf("HTTP 观测未落库: total=%d items=%+v", total, observations)
	}
	observation := observations[0]
	if strings.Contains(observation.HeaderSanitized, "secret") ||
		!strings.Contains(observation.HeaderSanitized, "session=***") {
		t.Fatalf("Header 未脱敏: %s", observation.HeaderSanitized)
	}
	if observation.BodyMMH3 == "" || observation.FaviconMD5 == "" {
		t.Fatalf("HTTP 观测哈希错误: %+v", observation)
	}
}

func TestHTTPRequestToolAcceptsSingleURLShorthand(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/portal/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<html><head><title>Portal</title></head><body>ok</body></html>`)
	}))
	defer server.Close()
	now := time.Now().UTC()
	httpsAssetURL := "https://" + strings.TrimPrefix(server.URL, "http://") + "/base"
	asset := database.Asset{
		ID: "asset-http-single-url", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "single url", Kind: "url", Value: httpsAssetURL,
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := service.db.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	tool := findSubAgentTool(t, []tool.BaseTool{service.httpRequestTool()}, httpRequestToolName)
	output, err := tool.InvokableRun(
		ctx,
		fmt.Sprintf(
			`{"method":"GET","url":%q,"include_screenshot":false}`,
			server.URL+"/portal/",
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	var payload httpRequestBatchResult
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Results) != 1 ||
		payload.Results[0].AssetID != asset.ID ||
		payload.Results[0].StatusCode != 200 ||
		payload.Results[0].Title != "Portal" {
		t.Fatalf("单 URL 请求结果错误: %+v", payload)
	}
	if _, err := tool.InvokableRun(
		ctx,
		`{"url":"https://outside.example/","asset_ids":["asset-http-single-url"]}`,
	); err == nil || !strings.Contains(err.Error(), "只能使用一个") {
		t.Fatalf("url 与 asset_ids 同时使用应被拒绝: %v", err)
	}
	if _, err := tool.InvokableRun(
		ctx,
		`{"url":"https://outside.example/"}`,
	); err == nil || !strings.Contains(err.Error(), "未在当前项目资产中登记") {
		t.Fatalf("项目外 URL 应被拒绝: %v", err)
	}
}

func TestHTTPRequestToolWithEmbeddedHTTPX(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Integration-Product", "sophon")
		_, _ = fmt.Fprint(w, `<html><head><title>HTTP Integration</title></head><body>ok</body></html>`)
	}))
	defer server.Close()
	service, ctx := openProjectToolService(t, true)
	fingerprintService, err := fingerprintpkg.New(filepath.Join(t.TempDir(), "integration-fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fingerprintService.Upsert(fingerprintpkg.Definition{
		Name: "Sophon-Integration", Rules: []string{`header="X-Integration-Product: sophon"`},
		Enabled: true, Priority: 90, Category: "test",
	}); err != nil {
		t.Fatal(err)
	}
	service.SetFingerprintService(fingerprintService)
	now := time.Now().UTC()
	asset := database.Asset{
		ID: "asset-http-request-integration", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "本地 HTTP 服务", Kind: "url", Value: server.URL,
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := service.db.CreateAsset(context.Background(), asset); err != nil {
		t.Fatal(err)
	}
	httpTool := findSubAgentTool(t, []tool.BaseTool{service.httpRequestTool()}, httpRequestToolName)
	output, err := httpTool.InvokableRun(ctx, `{
		"asset_ids":["asset-http-request-integration"],
		"include_screenshot":false
	}`)
	if err != nil {
		t.Fatal(err)
	}
	var payload httpRequestBatchResult
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatalf("解析 http_request 输出失败: %v\n%s", err, output)
	}
	if len(payload.Results) != 1 ||
		payload.Results[0].StatusCode != 200 ||
		payload.Results[0].Title == "" ||
		payload.Results[0].BodyLength <= 0 ||
		len(payload.Results[0].Fingerprints) != 1 ||
		payload.Results[0].Fingerprints[0].Name != "Sophon-Integration" {
		t.Fatalf("真实 httpx 探测结果错误: %+v", payload)
	}
	if !strings.Contains(payload.Results[0].ResponseBody, "<html") || strings.Contains(output, "raw_header") {
		t.Fatalf("真实 http_request 输出缺少完整 Body 或泄露原始 Header: %s", output)
	}
}

func TestHTTPRequestToolSupportsPostHeadersAndUnlimitedBody(t *testing.T) {
	const payloadSize = 2 << 20
	requestBody := strings.Repeat("Q", payloadSize)
	responseBody := strings.Repeat("R", payloadSize)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("请求方法错误: %s", r.Method)
		}
		if r.Header.Get("X-Sophon-Test") != "yes" {
			t.Errorf("自定义 Header 未发送: %v", r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("读取请求 Body 失败: %v", err)
		}
		if len(body) != len(requestBody) {
			t.Errorf("请求 Body 被截断: got=%d want=%d", len(body), len(requestBody))
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, responseBody)
	}))
	defer server.Close()

	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	asset := database.Asset{
		ID: "asset-http-request-post", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "POST 目标", Kind: "url", Value: server.URL + "/submit",
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := service.db.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]interface{}{
		"requests": []map[string]interface{}{
			{
				"asset_id": asset.ID,
				"method":   "POST",
				"headers": map[string]string{
					"Content-Type":  "text/plain",
					"X-Sophon-Test": "yes",
				},
				"body": requestBody,
			},
		},
		"include_screenshot": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpTool := findSubAgentTool(t, []tool.BaseTool{service.httpRequestTool()}, httpRequestToolName)
	output, err := httpTool.InvokableRun(ctx, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	var payload httpRequestBatchResult
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatalf("解析 http_request 输出失败: %v", err)
	}
	if len(payload.Results) != 1 ||
		payload.Results[0].Method != "POST" ||
		payload.Results[0].StatusCode != 200 ||
		len(payload.Results[0].ResponseBody) != len(responseBody) {
		t.Fatalf("POST 或完整响应 Body 结果错误: %+v", payload)
	}
}

func TestHTTPRequestToolSupportsPerAssetRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/get":
			if r.Method != http.MethodGet || r.Header.Get("X-Mode") != "get" {
				t.Errorf("GET 请求参数错误: method=%s headers=%v", r.Method, r.Header)
			}
			_, _ = io.WriteString(w, "get-response")
		case "/post":
			body, _ := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || string(body) != "post-body" {
				t.Errorf("POST 请求参数错误: method=%s body=%q", r.Method, body)
			}
			_, _ = io.WriteString(w, "post-response")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assets := []database.Asset{
		{
			ID: "asset-http-request-multi-get", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "GET 目标", Kind: "url", Value: server.URL + "/get",
			Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-http-request-multi-post", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "POST 目标", Kind: "url", Value: server.URL + "/post",
			Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
	}
	for _, asset := range assets {
		if err := service.db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(map[string]interface{}{
		"requests": []map[string]interface{}{
			{
				"asset_id": assets[0].ID,
				"method":   "GET",
				"headers":  map[string]string{"X-Mode": "get"},
			},
			{
				"asset_id": assets[1].ID,
				"method":   "POST",
				"headers":  map[string]string{"Content-Type": "text/plain"},
				"body":     "post-body",
			},
		},
		"include_screenshot": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpTool := findSubAgentTool(t, []tool.BaseTool{service.httpRequestTool()}, httpRequestToolName)
	output, err := httpTool.InvokableRun(ctx, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	var payload httpRequestBatchResult
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatalf("解析 http_request 输出失败: %v", err)
	}
	if len(payload.Results) != 2 {
		t.Fatalf("独立请求结果数量错误: %+v", payload)
	}
	byAsset := make(map[string]httpRequestToolResult)
	for _, item := range payload.Results {
		byAsset[item.AssetID] = item
	}
	if byAsset[assets[0].ID].Method != "GET" ||
		byAsset[assets[0].ID].ResponseBody != "get-response" ||
		byAsset[assets[1].ID].Method != "POST" ||
		byAsset[assets[1].ID].ResponseBody != "post-response" {
		t.Fatalf("每资产独立请求结果错误: %+v", byAsset)
	}
}

func TestEmbeddedHTTPXScreenshotIntegration(t *testing.T) {
	if strings.TrimSpace(os.Getenv("SOPHON_HTTPX_SCREENSHOT_INTEGRATION")) != "1" {
		t.Skip("未启用内置 HTTP Runner 截图集成测试")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<html><head><title>Screenshot Integration</title></head><body><h1>ok</h1></body></html>`)
	}))
	defer server.Close()
	service, _ := openProjectToolService(t, true)
	results, err := service.runEmbeddedHTTPX(context.Background(), []string{server.URL}, true)
	if err != nil {
		t.Fatalf("内置 Runner 截图失败: %v", err)
	}
	for _, result := range results {
		if len(result.ScreenshotBytes) >= 8 &&
			string(result.ScreenshotBytes[:8]) == "\x89PNG\r\n\x1a\n" {
			return
		}
	}
	t.Fatalf("内置 Runner 未返回有效 PNG 截图: %+v", results)
}

func TestAutomaticTriagePersistsProfilesAndBoundsBody(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<html><head><title>Auto Triage</title></head><body>")
		_, _ = w.Write(bytes.Repeat([]byte("A"), 2<<20))
		_, _ = fmt.Fprint(w, "</body></html>")
	}))
	defer server.Close()
	now := time.Now().UTC()
	assets := make([]database.Asset, 0, 3)
	for index := 0; index < 3; index++ {
		asset := database.Asset{
			ID:            "auto-triage-asset-" + strconv.Itoa(index),
			ProjectID:     "project-tools",
			OwnerUserID:   "user-1",
			Name:          "自动 Triage",
			Kind:          "url",
			Value:         server.URL + "/" + strconv.Itoa(index),
			Status:        "active",
			Source:        database.AssetSourceManual,
			QualityStatus: database.AssetQualityValid,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := service.db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		assets = append(assets, asset)
	}
	results, err := service.probeHTTPAssets(ctx, "project-tools", "user-1", assets, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(assets) {
		t.Fatalf("自动 Triage 结果数量错误: %+v", results)
	}
	for _, result := range results {
		if result.ProbeState != database.AssetHTTPProbeReady {
			t.Fatalf("自动 Triage 未即时写入 ready profile: %+v", result)
		}
		if len(result.ResponseBody) > autoTriageBodyLimit {
			t.Fatalf("自动 Triage Body 未限流: got=%d limit=%d", len(result.ResponseBody), autoTriageBodyLimit)
		}
	}
	for _, asset := range assets {
		profile, err := service.db.GetAssetHTTPProfile(ctx, "project-tools", asset.ID)
		if err != nil || profile == nil ||
			profile.ProbeState != database.AssetHTTPProbeReady ||
			!strings.EqualFold(profile.Title, "Auto Triage") ||
			profile.PriorityScore <= 0 {
			t.Fatalf("自动 Triage Profile 未落库: asset=%s profile=%+v err=%v", asset.ID, profile, err)
		}
		var screenshotState string
		if err := service.db.QueryRowContext(
			ctx,
			`SELECT screenshot_state FROM asset_http_profiles
			 WHERE project_id = ? AND asset_id = ?`,
			"project-tools",
			asset.ID,
		).Scan(&screenshotState); err != nil {
			t.Fatalf("读取截图状态失败: %v", err)
		}
		if screenshotState != database.AssetScreenshotPending {
			t.Fatalf("批量 Triage 只应排队截图，不应同步截图: state=%s", screenshotState)
		}
	}
}

func TestEmbeddedHTTPXCancelStopsBlockedBatch(t *testing.T) {
	service, _ := openProjectToolService(t, true)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := service.runEmbeddedHTTPXRequestConfigured(
		ctx,
		[]string{server.URL},
		embeddedHTTPXRequest{Method: http.MethodGet, Headers: map[string]string{}},
		false,
		embeddedHTTPXConfig{
			MaxResponseBodySize:     autoTriageBodyLimit,
			ResponseBodyPreviewSize: autoTriageBodyLimit,
			StoreResponse:           false,
			ResponseInStdout:        false,
		},
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Runner 未返回截止错误: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("Runner 取消耗时过长: %s", elapsed)
	}
}

func TestAutoTriageBatchTimeout(t *testing.T) {
	for _, testCase := range []struct {
		targets int
		want    time.Duration
	}{
		{targets: 0, want: 20 * time.Second},
		{targets: 1, want: 30 * time.Second},
		{targets: autoTriageConcurrency, want: 30 * time.Second},
		{targets: autoTriageConcurrency + 1, want: 40 * time.Second},
		{targets: 10, want: 40 * time.Second},
	} {
		if got := autoTriageBatchTimeout(testCase.targets); got != testCase.want {
			t.Fatalf("批次看门狗错误: targets=%d got=%s want=%s", testCase.targets, got, testCase.want)
		}
	}
}
