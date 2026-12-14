package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"sophon/internal/database"
	fingerprintpkg "sophon/internal/fingerprint"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
	"golang.org/x/net/http/httpguts"
)

const (
	httpRequestToolName = "http_request"
	httpRequestTimeout  = 10 * time.Minute

	autoTriageBodyLimit    = 1 << 20
	autoTriageConcurrency  = 6
	autoTriagePerTargetTTL = 10 * time.Second
	autoTriageBatchGrace   = 20 * time.Second
	autoTriageProgressStep = 5
)

type httpRequestToolResult struct {
	AssetID          string                          `json:"asset_id"`
	InputURL         string                          `json:"input_url"`
	Method           string                          `json:"method"`
	FinalURL         string                          `json:"final_url"`
	IP               string                          `json:"ip,omitempty"`
	Host             string                          `json:"host,omitempty"`
	Port             int                             `json:"port,omitempty"`
	Scheme           string                          `json:"scheme,omitempty"`
	Title            string                          `json:"title"`
	StatusCode       int                             `json:"status_code"`
	BodyLength       int64                           `json:"body_length"`
	ResponseBody     string                          `json:"response_body,omitempty"`
	ContentType      string                          `json:"content_type"`
	Server           string                          `json:"server"`
	Technologies     []string                        `json:"technologies,omitempty"`
	IconHash         string                          `json:"icon_hash,omitempty"`
	RedirectLocation string                          `json:"redirect_location,omitempty"`
	RedirectChain    []database.HTTPRedirectHop      `json:"redirect_chain,omitempty"`
	RedirectBlocked  bool                            `json:"redirect_blocked,omitempty"`
	ProbeState       string                          `json:"probe_state"`
	ScreenshotState  string                          `json:"screenshot_state,omitempty"`
	ScreenshotURL    string                          `json:"screenshot_url,omitempty"`
	Fingerprints     []httpRequestFingerprintSummary `json:"fingerprints,omitempty"`
	FingerprintCount int                             `json:"fingerprint_count,omitempty"`
	Error            string                          `json:"error,omitempty"`
}

type httpRequestProbeSpec struct {
	Asset   database.Asset
	URL     string
	Method  string
	Headers map[string]string
	Body    string
}

type httpRequestFingerprintSummary struct {
	Name          string   `json:"name"`
	Category      string   `json:"category,omitempty"`
	Priority      int      `json:"priority,omitempty"`
	RuleVersion   string   `json:"rule_version,omitempty"`
	MatchedFields []string `json:"matched_fields,omitempty"`
}

type httpRequestBatchResult struct {
	Results []httpRequestToolResult `json:"results"`
	Summary map[string]int          `json:"summary"`
}

type httpRequestOutput struct {
	Input           string            `json:"input"`
	URL             string            `json:"url"`
	FinalURL        string            `json:"final_url"`
	Scheme          string            `json:"scheme"`
	Host            string            `json:"host"`
	IP              string            `json:"ip"`
	Path            string            `json:"path"`
	Port            string            `json:"port"`
	Title           string            `json:"title"`
	WebServer       string            `json:"webserver"`
	ContentType     string            `json:"content_type"`
	Location        string            `json:"location"`
	StatusCode      int               `json:"status_code"`
	ContentLength   int               `json:"content_length"`
	Body            string            `json:"body"`
	RawHeader       string            `json:"raw_header"`
	Header          map[string]any    `json:"header"`
	Tech            []string          `json:"tech"`
	IconHash        string            `json:"favicon"`
	IconMD5         string            `json:"favicon_md5"`
	FaviconURL      string            `json:"favicon_url"`
	Hash            map[string]string `json:"hash"`
	TLS             httpRequestTLS    `json:"tls"`
	Chain           []httpRequestHop  `json:"chain"`
	Failed          bool              `json:"failed"`
	Error           string            `json:"error"`
	ScreenshotBytes []byte            `json:"-"`
}

type httpRequestTLS struct {
	SubjectDN   string   `json:"subject_dn"`
	SubjectCN   string   `json:"subject_cn"`
	SubjectAN   []string `json:"subject_an"`
	IssuerDN    string   `json:"issuer_dn"`
	IssuerCN    string   `json:"issuer_cn"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	TLSSVersion string   `json:"tls_version"`
	Cipher      string   `json:"cipher"`
}

type httpRequestHop struct {
	RequestURL string `json:"request-url"`
	StatusCode int    `json:"status_code"`
	Location   string `json:"location"`
}

func normalizeHTTPRequestMethod(value string) (string, error) {
	method := strings.ToUpper(strings.TrimSpace(value))
	if method == "" {
		return http.MethodGet, nil
	}
	if !httpguts.ValidHeaderFieldName(method) {
		return "", fmt.Errorf("method 必须是合法 HTTP token")
	}
	return method, nil
}

func normalizeHTTPRequestHeaders(headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return map[string]string{}, nil
	}
	result := make(map[string]string, len(headers))
	for name, value := range headers {
		name = strings.TrimSpace(name)
		if !httpguts.ValidHeaderFieldName(name) {
			return nil, fmt.Errorf("Header 名称不合法: %q", name)
		}
		if !httpguts.ValidHeaderFieldValue(value) {
			return nil, fmt.Errorf("Header %s 的值包含非法换行或控制字符", name)
		}
		result[http.CanonicalHeaderKey(name)] = value
	}
	return result, nil
}

func (s *Service) httpRequestTool() tool.BaseTool {
	return &jsonTool{
		name: httpRequestToolName,
		desc: "对当前项目资产执行完整 HTTP 请求，支持任意方法、自定义 Header 和 Body，返回完整响应 Body、状态码、技术栈、指纹、截图状态和精简错误。http_request 无法表达需求时可直接使用 exec。",
		params: map[string]*schema.ParameterInfo{
			"url":       stringParam("单个目标 URL；Host 必须属于当前项目授权范围，可切换 HTTP/HTTPS、端口和路径"),
			"asset_ids": stringArrayParam("当前项目中的资产 ID 数组"),
			"method":    stringParam("HTTP 方法，默认 GET；支持 POST、PUT、PATCH、DELETE、OPTIONS、HEAD 等"),
			"headers": {
				Type:     schema.Object,
				Desc:     "请求 Header 对象，应用到本批次所有资产",
				Required: false,
			},
			"body": stringParam("请求 Body，不做平台长度限制"),
			"requests": {
				Type:     schema.Array,
				Desc:     "按资产生成的请求数组，每项支持 asset_id/method/headers/body；与方法/Header/Body 全局参数互斥",
				Required: false,
			},
			"include_screenshot": {
				Type:     schema.Boolean,
				Desc:     "是否尝试同步生成截图，默认 true",
				Required: false,
			},
			"match_fingerprints": {
				Type:     schema.Boolean,
				Desc:     "是否在平台内部执行指纹匹配，默认 true",
				Required: false,
			},
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				URL      string            `json:"url"`
				AssetIDs []string          `json:"asset_ids"`
				Method   string            `json:"method"`
				Headers  map[string]string `json:"headers"`
				Body     string            `json:"body"`
				Requests []struct {
					AssetID string            `json:"asset_id"`
					Method  string            `json:"method"`
					Headers map[string]string `json:"headers"`
					Body    string            `json:"body"`
				} `json:"requests"`
				IncludeScreenshot *bool `json:"include_screenshot"`
				MatchFingerprints *bool `json:"match_fingerprints"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			request.URL = strings.TrimSpace(request.URL)
			targetModes := 0
			if request.URL != "" {
				targetModes++
			}
			if len(request.AssetIDs) > 0 {
				targetModes++
			}
			if len(request.Requests) > 0 {
				targetModes++
			}
			if targetModes == 0 {
				return "", fmt.Errorf("url、asset_ids 或 requests 至少提供一个")
			}
			if targetModes > 1 {
				return "", fmt.Errorf("url、asset_ids 与 requests 只能使用一个")
			}
			_, userID, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			var requestURLAsset *database.Asset
			if request.URL != "" {
				asset, resolveErr := s.resolveHTTPRequestURLAsset(
					ctx,
					projectID,
					userID,
					request.URL,
				)
				if resolveErr != nil {
					return "", resolveErr
				}
				requestURLAsset = &asset
			}
			type requestInput struct {
				AssetID string
				URL     string
				Method  string
				Headers map[string]string
				Body    string
			}
			inputs := make([]requestInput, 0, len(request.AssetIDs)+len(request.Requests))
			if requestURLAsset != nil {
				inputs = append(inputs, requestInput{
					AssetID: requestURLAsset.ID,
					URL:     request.URL,
					Method:  request.Method,
					Headers: request.Headers,
					Body:    request.Body,
				})
			} else if len(request.Requests) > 0 {
				for _, item := range request.Requests {
					inputs = append(inputs, requestInput{
						AssetID: strings.TrimSpace(item.AssetID),
						Method:  item.Method,
						Headers: item.Headers,
						Body:    item.Body,
					})
				}
			} else {
				for _, assetID := range normalizeUniqueStrings(request.AssetIDs) {
					inputs = append(inputs, requestInput{
						AssetID: assetID,
						Method:  request.Method,
						Headers: request.Headers,
						Body:    request.Body,
					})
				}
			}
			seenAssets := make(map[string]bool, len(inputs))
			specs := make([]httpRequestProbeSpec, 0, len(inputs))
			for _, input := range inputs {
				if input.AssetID == "" || seenAssets[input.AssetID] {
					continue
				}
				asset, err := s.db.GetAsset(ctx, input.AssetID, userID)
				if err != nil || asset == nil || asset.ProjectID != projectID {
					continue
				}
				headers, err := normalizeHTTPRequestHeaders(input.Headers)
				if err != nil {
					return "", fmt.Errorf("资产 %s 的请求 Header 不合法: %w", input.AssetID, err)
				}
				method, err := normalizeHTTPRequestMethod(input.Method)
				if err != nil {
					return "", fmt.Errorf("资产 %s 的请求方法不合法: %w", input.AssetID, err)
				}
				seenAssets[input.AssetID] = true
				specs = append(specs, httpRequestProbeSpec{
					Asset:   *asset,
					URL:     input.URL,
					Method:  method,
					Headers: headers,
					Body:    input.Body,
				})
			}
			if len(specs) == 0 {
				return "", fmt.Errorf("没有可探测的当前项目资产")
			}
			includeScreenshot := true
			if request.IncludeScreenshot != nil {
				includeScreenshot = *request.IncludeScreenshot
			}
			matchFingerprints := true
			if request.MatchFingerprints != nil {
				matchFingerprints = *request.MatchFingerprints
			}
			results, err := s.probeHTTPRequests(
				ctx,
				projectID,
				userID,
				specs,
				includeScreenshot,
				matchFingerprints,
			)
			if err != nil {
				return "", err
			}
			summary := map[string]int{"total": len(results)}
			for _, result := range results {
				if result.ProbeState == database.AssetHTTPProbeReady {
					summary["ready"]++
				} else {
					summary["failed"]++
				}
				if result.ScreenshotState == database.AssetScreenshotReady {
					summary["screenshots"]++
				}
				summary["fingerprints"] += result.FingerprintCount
			}
			data, err := json.Marshal(httpRequestBatchResult{Results: results, Summary: summary})
			if err != nil {
				return "", err
			}
			return string(data), nil
		},
	}
}

func (s *Service) probeHTTPAssets(
	ctx context.Context,
	projectID string,
	userID string,
	assets []database.Asset,
	matchFingerprints bool,
) ([]httpRequestToolResult, error) {
	return s.probeHTTPAssetsTriage(
		ctx,
		projectID,
		userID,
		assets,
		false,
		matchFingerprints,
	)
}

func (s *Service) probeHTTPAssetsTriage(
	ctx context.Context,
	projectID string,
	userID string,
	assets []database.Asset,
	includeScreenshot bool,
	matchFingerprints bool,
) ([]httpRequestToolResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("HTTP 探测服务不可用")
	}
	project, err := s.db.GetActiveProject(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	eligible := make([]database.Asset, 0, len(assets))
	for _, asset := range assets {
		if database.AssetHTTPTriageEligible(project.Scope, asset) {
			eligible = append(eligible, asset)
		}
	}
	if len(eligible) == 0 {
		return nil, fmt.Errorf("没有通过项目授权范围校验的 HTTP 资产")
	}
	assetByInput := make(map[string]database.Asset, len(eligible))
	targets := make([]string, 0, len(eligible))
	for _, asset := range eligible {
		target := strings.TrimSpace(asset.Value)
		if target == "" {
			continue
		}
		targets = append(targets, target)
		assetByInput[strings.ToLower(target)] = asset
	}
	runCtx, cancelRun := context.WithTimeout(
		ctx,
		autoTriageBatchTimeout(len(targets)),
	)
	rawResults, runErr := s.runEmbeddedHTTPXRequestConfigured(
		runCtx,
		targets,
		embeddedHTTPXRequest{Method: http.MethodGet, Headers: map[string]string{}},
		false,
		embeddedHTTPXConfig{
			MaxResponseBodySize:     autoTriageBodyLimit,
			ResponseBodyPreviewSize: autoTriageBodyLimit,
			StoreResponse:           false,
			ResponseInStdout:        false,
			Threads:                 autoTriageConcurrency,
			RateLimit:               20,
		},
	)
	cancelRun()

	resultsByAsset := make(map[string]httpRequestToolResult, len(eligible))
	ready := 0
	failed := 0
	processed := 0
	logProgress := func() {
		processed++
		if processed%autoTriageProgressStep == 0 || processed == len(eligible) {
			log.Printf(
				"asset HTTP triage progress project=%s processed=%d/%d ready=%d failed=%d",
				projectID,
				processed,
				len(eligible),
				ready,
				failed,
			)
		}
	}
	for _, rawResult := range rawResults {
		output := httpRequestOutputFromRunnerResult(rawResult)
		asset, ok := matchHTTPRequestAsset(output, assetByInput, eligible, resultsByAsset)
		if !ok {
			continue
		}
		pWriteCtx, cancelWrite := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		result, _, persistErr := s.persistHTTPRequestOutput(
			pWriteCtx,
			projectID,
			userID,
			asset,
			output,
			matchFingerprints,
		)
		cancelWrite()
		if persistErr != nil || result.ProbeState != database.AssetHTTPProbeReady {
			result = s.persistAutomaticTriageFailure(
				ctx,
				projectID,
				userID,
				asset,
				firstNonEmpty(errText(persistErr), result.Error, "http_probe_failed"),
			)
			failed++
		} else {
			ready++
		}
		resultsByAsset[asset.ID] = result
		logProgress()
	}

	missingReason := "http_probe_failed"
	retryMissing := false
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		missingReason = "batch_timeout"
		retryMissing = true
	case errors.Is(ctx.Err(), context.Canceled):
		missingReason = "batch_cancelled"
		retryMissing = true
	case errors.Is(runErr, context.DeadlineExceeded):
		missingReason = "batch_timeout"
		retryMissing = true
	case runErr != nil:
		missingReason += ": " + truncateProjectText(runErr.Error(), 500)
	}
	results := make([]httpRequestToolResult, 0, len(eligible))
	for _, asset := range eligible {
		result, ok := resultsByAsset[asset.ID]
		if !ok {
			if retryMissing {
				result = s.persistAutomaticTriageRetry(
					ctx,
					projectID,
					userID,
					asset,
					missingReason,
				)
			} else {
				result = s.persistAutomaticTriageFailure(
					ctx,
					projectID,
					userID,
					asset,
					missingReason,
				)
			}
			failed++
			logProgress()
		}
		results = append(results, result)
	}
	syncCtx, cancelSync := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancelSync()
	if err := s.db.SyncProjectAssetWork(syncCtx, projectID, userID); err != nil {
		return results, fmt.Errorf("同步资产工作队列失败: %w", err)
	}
	return results, nil
}

func (s *Service) resolveHTTPRequestURLAsset(
	ctx context.Context,
	projectID string,
	userID string,
	rawURL string,
) (database.Asset, error) {
	rawURL = strings.TrimSpace(rawURL)
	target, err := url.Parse(rawURL)
	if err != nil || target.Hostname() == "" ||
		(target.Scheme != "http" && target.Scheme != "https") ||
		target.User != nil {
		return database.Asset{}, fmt.Errorf("url 必须是有效的 HTTP/HTTPS 资产地址")
	}
	project, err := s.db.GetActiveProject(ctx, projectID, userID)
	if err != nil {
		return database.Asset{}, err
	}
	assets, err := s.db.ListProjectAssets(ctx, projectID, userID)
	if err != nil {
		return database.Asset{}, err
	}
	targetScheme := strings.ToLower(target.Scheme)
	targetHost := strings.ToLower(target.Hostname())
	targetPort := target.Port()
	if targetPort == "" {
		switch targetScheme {
		case "https":
			targetPort = "443"
		case "http":
			targetPort = "80"
		}
	}
	var best *database.Asset
	bestScore := -1
	for index := range assets {
		asset := assets[index]
		kind := strings.ToLower(strings.TrimSpace(asset.Kind))
		if kind != "url" && kind != "domain" && kind != "ip" && kind != "host" {
			continue
		}
		rawAssetURL := strings.TrimSpace(firstNonEmpty(asset.NormalizedValue, asset.Value))
		assetURL, parseErr := url.Parse(rawAssetURL)
		if kind != "url" && (parseErr != nil || assetURL.Hostname() == "") {
			assetURL, parseErr = url.Parse("//" + rawAssetURL)
		}
		if parseErr != nil || assetURL.Hostname() == "" ||
			strings.ToLower(assetURL.Hostname()) != targetHost {
			continue
		}
		score := 1
		if kind == "url" {
			score += 20
		}
		assetScheme := strings.ToLower(assetURL.Scheme)
		assetPort := assetURL.Port()
		if assetPort == "" {
			switch assetScheme {
			case "https":
				assetPort = "443"
			case "http":
				assetPort = "80"
			}
		}
		if assetScheme == targetScheme && kind == "url" {
			score += 8
		}
		if assetPort == targetPort && kind == "url" {
			score += 4
		}
		if strings.TrimRight(strings.TrimSpace(asset.Value), "/") == strings.TrimRight(rawURL, "/") {
			score += 20
		}
		if score > bestScore {
			candidate := asset
			best = &candidate
			bestScore = score
		}
	}
	if best == nil {
		return database.Asset{}, fmt.Errorf("url Host 未在当前项目资产中登记")
	}
	targetAsset := *best
	targetAsset.Kind = "url"
	targetAsset.Value = rawURL
	targetAsset.NormalizedValue = rawURL
	targetAsset.Status = "active"
	targetAsset.QualityStatus = database.AssetQualityValid
	if !database.AssetHTTPTriageEligible(project.Scope, targetAsset) {
		return database.Asset{}, fmt.Errorf("url 未命中当前项目授权范围")
	}
	return targetAsset, nil
}

func autoTriageBatchTimeout(targetCount int) time.Duration {
	if targetCount <= 0 {
		return autoTriageBatchGrace
	}
	waves := (targetCount + autoTriageConcurrency - 1) / autoTriageConcurrency
	return time.Duration(waves)*autoTriagePerTargetTTL + autoTriageBatchGrace
}

func (s *Service) persistAutomaticTriageFailure(
	ctx context.Context,
	projectID string,
	userID string,
	asset database.Asset,
	reason string,
) httpRequestToolResult {
	reason = truncateProjectText(strings.TrimSpace(reason), 1000)
	if reason == "" {
		reason = "http_probe_failed"
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	result, _, err := s.persistHTTPRequestOutput(
		writeCtx,
		projectID,
		userID,
		asset,
		httpRequestOutput{Failed: true, Error: reason},
		false,
	)
	if err != nil {
		result.AssetID = asset.ID
		result.InputURL = asset.Value
		result.ProbeState = database.AssetHTTPProbeFailed
		result.Error = truncateProjectText(reason+": "+err.Error(), 1500)
	}
	return result
}

func (s *Service) persistAutomaticTriageRetry(
	ctx context.Context,
	projectID string,
	userID string,
	asset database.Asset,
	reason string,
) httpRequestToolResult {
	reason = truncateProjectText(strings.TrimSpace(reason), 1000)
	if reason == "" {
		reason = "batch_timeout"
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	now := time.Now().UTC()
	profile, err := s.db.UpsertAssetHTTPProfile(
		writeCtx,
		database.AssetHTTPProfile{
			ProjectID:   projectID,
			AssetID:     asset.ID,
			OwnerUserID: userID,
			InputURL:    asset.Value,
			FinalURL:    asset.Value,
			ProbeState:  database.AssetHTTPProbeRetryPending,
			ProbeError:  reason,
			ProbedAt:    now,
		},
	)
	result := httpRequestToolResult{
		AssetID:    asset.ID,
		InputURL:   asset.Value,
		ProbeState: database.AssetHTTPProbeRetryPending,
		Error:      reason,
	}
	if err != nil {
		result.ProbeState = database.AssetHTTPProbeFailed
		result.Error = truncateProjectText(reason+": "+err.Error(), 1500)
		return result
	}
	if profile != nil {
		result.ProbeState = profile.ProbeState
		result.Error = profile.ProbeError
	}
	return result
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Service) probeHTTPRequests(
	ctx context.Context,
	projectID string,
	userID string,
	specs []httpRequestProbeSpec,
	includeScreenshot bool,
	matchFingerprints bool,
) ([]httpRequestToolResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("HTTP 探测服务不可用")
	}
	if len(specs) == 0 {
		return nil, nil
	}
	project, err := s.db.GetActiveProject(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	eligible := make([]httpRequestProbeSpec, 0, len(specs))
	for _, spec := range specs {
		if database.AssetHTTPTriageEligible(project.Scope, spec.Asset) {
			eligible = append(eligible, spec)
		}
	}
	if len(eligible) == 0 {
		return nil, fmt.Errorf("没有通过项目授权范围校验的 HTTP 资产")
	}
	runCtx, cancel := context.WithTimeout(ctx, httpRequestTimeout)
	defer cancel()
	resultsByAsset := make(map[string]httpRequestToolResult, len(eligible))
	profilesByAsset := make(map[string]database.AssetHTTPProfile, len(eligible))
	screenshotBytesByAsset := make(map[string][]byte, len(eligible))
	groups := make(map[string][]httpRequestProbeSpec)
	groupOrder := make([]string, 0)
	for _, spec := range eligible {
		rawKey, _ := json.Marshal(struct {
			Method  string
			Headers map[string]string
			Body    string
		}{
			Method:  spec.Method,
			Headers: spec.Headers,
			Body:    spec.Body,
		})
		key := string(rawKey)
		if _, exists := groups[key]; !exists {
			groupOrder = append(groupOrder, key)
		}
		groups[key] = append(groups[key], spec)
	}
	for _, key := range groupOrder {
		group := groups[key]
		assetByInput := make(map[string]database.Asset, len(group))
		targets := make([]string, 0, len(group))
		assets := make([]database.Asset, 0, len(group))
		for _, spec := range group {
			target := strings.TrimSpace(firstNonEmpty(spec.URL, spec.Asset.Value))
			if target == "" {
				continue
			}
			assetByInput[strings.ToLower(target)] = spec.Asset
			targets = append(targets, target)
			assets = append(assets, spec.Asset)
		}
		if len(targets) == 0 {
			continue
		}
		rawResults, runErr := s.runEmbeddedHTTPXRequest(
			runCtx,
			targets,
			embeddedHTTPXRequest{
				Method:  group[0].Method,
				Headers: group[0].Headers,
				Body:    group[0].Body,
			},
			includeScreenshot,
		)
		if runErr != nil {
			return nil, fmt.Errorf("HTTP 探测失败: %w", runErr)
		}
		for _, rawResult := range rawResults {
			output := httpRequestOutputFromRunnerResult(rawResult)
			asset, ok := matchHTTPRequestAsset(output, assetByInput, assets, resultsByAsset)
			if !ok {
				continue
			}
			result, profile, persistErr := s.persistHTTPRequestOutput(
				ctx,
				projectID,
				userID,
				asset,
				output,
				matchFingerprints,
			)
			if persistErr != nil {
				result.Error = persistErr.Error()
			}
			result.Method = group[0].Method
			result.ResponseBody = output.Body
			resultsByAsset[asset.ID] = result
			profilesByAsset[asset.ID] = profile
			if len(output.ScreenshotBytes) > 0 {
				screenshotBytesByAsset[asset.ID] = append([]byte(nil), output.ScreenshotBytes...)
			}
		}
	}
	results := make([]httpRequestToolResult, 0, len(eligible))
	processed := make([]string, 0, len(eligible))
	ready := 0
	failed := 0
	for _, spec := range eligible {
		asset := spec.Asset
		result, ok := resultsByAsset[asset.ID]
		if !ok {
			output := httpRequestOutput{Error: "HTTP 探测未返回该资产"}
			result, _, _ = s.persistHTTPRequestOutput(
				ctx,
				projectID,
				userID,
				asset,
				output,
				false,
			)
			result.Method = spec.Method
		}
		profile := profilesByAsset[asset.ID]
		processed = append(processed, asset.ID)
		if result.ProbeState == database.AssetHTTPProbeReady {
			ready++
			if includeScreenshot {
				result.ScreenshotState, result.ScreenshotURL = s.captureHTTPRequestScreenshotBytes(
					ctx,
					*project,
					asset,
					profile,
					screenshotBytesByAsset[asset.ID],
				)
			} else {
				result.ScreenshotState = database.AssetScreenshotPending
			}
		} else {
			failed++
		}
		results = append(results, result)
	}
	if err := s.db.SyncProjectAssetWork(ctx, projectID, userID); err != nil {
		return results, fmt.Errorf("同步资产工作队列失败: %w", err)
	}
	username := userID
	if user, err := s.db.GetUserByID(ctx, userID); err == nil && user != nil {
		username = user.Username
	}
	_ = s.db.AddAuditLog(ctx, database.AuditLog{
		UserID: userID, Username: username,
		Action: "asset.http_request", ResourceType: "project", ResourceID: projectID,
		Result: "success",
		Detail: fmt.Sprintf("assets=%d ready=%d failed=%d", len(processed), ready, failed),
	})
	s.WakeProjectOrchestrations(projectID)
	return results, nil
}

func (s *Service) captureHTTPRequestScreenshotBytes(
	ctx context.Context,
	project database.Project,
	asset database.Asset,
	profile database.AssetHTTPProfile,
	screenshotBytes []byte,
) (string, string) {
	target := database.AssetScreenshotTarget{
		ProjectID: project.ID, ProjectScope: project.Scope, Asset: asset,
		URL: profile.FinalURL, StatusCode: profile.StatusCode, ContentType: profile.ContentType,
	}
	if err := validateAssetScreenshotTarget(target); err != nil {
		_ = s.db.FailAssetScreenshot(ctx, project.ID, asset.ID, err.Error(), time.Time{})
		return database.AssetScreenshotFailed, ""
	}
	attempt, err := s.db.BeginAssetScreenshotAttempt(ctx, project.ID, asset.ID)
	if err != nil || attempt == 0 {
		return database.AssetScreenshotPending, ""
	}
	if len(screenshotBytes) == 0 {
		message := "内置 HTTP Runner 未生成截图"
		_ = s.db.FailAssetScreenshot(ctx, project.ID, asset.ID, message, time.Time{})
		return database.AssetScreenshotFailed, ""
	}
	relativePath, size, err := s.storeAssetScreenshotBytes(target, screenshotBytes)
	if err != nil {
		_ = s.db.FailAssetScreenshot(ctx, project.ID, asset.ID, err.Error(), time.Time{})
		return database.AssetScreenshotFailed, ""
	}
	if err := s.db.CompleteAssetScreenshot(ctx, project.ID, asset.ID, relativePath, size); err != nil {
		return database.AssetScreenshotFailed, ""
	}
	return database.AssetScreenshotReady, "/api/assets/" + url.PathEscape(asset.ID) + "/screenshot"
}

func (s *Service) persistHTTPRequestOutput(
	ctx context.Context,
	projectID string,
	userID string,
	asset database.Asset,
	output httpRequestOutput,
	matchFingerprints bool,
) (httpRequestToolResult, database.AssetHTTPProfile, error) {
	result := httpRequestToolResult{
		AssetID: asset.ID, InputURL: asset.Value, ProbeState: database.AssetHTTPProbeFailed,
	}
	if output.Failed && strings.TrimSpace(output.Error) == "" {
		output.Error = "HTTP 探测失败"
	}
	profile := database.AssetHTTPProfile{
		ProjectID: projectID, AssetID: asset.ID, OwnerUserID: userID,
		InputURL: asset.Value, FinalURL: asset.Value,
		ProbeState: database.AssetHTTPProbeFailed, ProbeError: output.Error,
		IPVerified: true,
	}
	result.Error = output.Error
	if output.StatusCode > 0 {
		finalURL := sanitizeHTTPURLForOutput(firstNonEmpty(output.FinalURL, output.URL, asset.Value))
		bodyLength := int64(output.ContentLength)
		if bodyLength <= 0 && output.Body != "" {
			bodyLength = int64(len([]byte(output.Body)))
		}
		bodyHash := strings.TrimSpace(output.Hash["body_sha256"])
		if bodyHash == "" {
			sum := sha256.Sum256([]byte(output.Body))
			bodyHash = hex.EncodeToString(sum[:])
		}
		profile.FinalURL = finalURL
		profile.IP = output.IP
		profile.StatusCode = output.StatusCode
		profile.Title = output.Title
		profile.BodyLength = bodyLength
		profile.BodyHash = bodyHash
		profile.Server = output.WebServer
		profile.ContentType = output.ContentType
		profile.RedirectLocation = output.Location
		profile.ProbeError = output.Error
		if strings.TrimSpace(output.Error) == "" {
			profile.ProbeState = database.AssetHTTPProbeReady
		}
		result.FinalURL = sanitizeHTTPURLForOutput(finalURL)
		result.IP = profile.IP
		result.Host = profile.Host
		result.Port = profile.Port
		result.Scheme = profile.Scheme
		result.Title = output.Title
		result.StatusCode = output.StatusCode
		result.BodyLength = bodyLength
		result.ContentType = output.ContentType
		result.Server = output.WebServer
		result.Technologies = append([]string(nil), output.Tech...)
		result.IconHash = output.IconHash
		result.RedirectLocation = sanitizeHTTPURLForOutput(output.Location)
		result.RedirectChain = sanitizeHTTPRedirectChain(httpRequestRedirectChain(output, finalURL))
		result.ProbeState = profile.ProbeState
		result.Error = output.Error
	}
	saved, saveErr := s.db.UpsertAssetHTTPProfile(ctx, profile)
	if saveErr != nil {
		result.ProbeState = database.AssetHTTPProbeFailed
		result.Error = saveErr.Error()
		return result, profile, nil
	}
	if saved != nil {
		result.ProbeState = saved.ProbeState
		result.IP = saved.IP
		result.Host = saved.Host
		result.Port = saved.Port
		result.Scheme = saved.Scheme
		profile = *saved
	}
	if profile.ProbeState == database.AssetHTTPProbeReady {
		fingerprints, fingerprintCount, observationErr := s.persistHTTPObservation(
			ctx,
			asset,
			profile,
			output,
			matchFingerprints,
		)
		if observationErr != nil {
			log.Printf("http observation persist failed: asset=%s err=%v", asset.ID, observationErr)
		} else {
			result.Fingerprints = fingerprints
			result.FingerprintCount = fingerprintCount
		}
		if _, portfolioErr := s.db.FinalizeProjectAssetHTTPPortfolio(
			ctx,
			projectID,
			userID,
		); portfolioErr != nil {
			result.Error = portfolioErr.Error()
			return result, profile, portfolioErr
		}
	}
	return result, profile, nil
}

func matchHTTPRequestAsset(
	output httpRequestOutput,
	assetByInput map[string]database.Asset,
	eligible []database.Asset,
	processed map[string]httpRequestToolResult,
) (database.Asset, bool) {
	for _, value := range []string{output.Input, output.URL, output.FinalURL} {
		key := strings.ToLower(strings.TrimSpace(value))
		if key == "" {
			continue
		}
		if asset, ok := assetByInput[key]; ok {
			if _, exists := processed[asset.ID]; !exists {
				return asset, true
			}
		}
	}
	outputHost := strings.ToLower(strings.TrimSpace(output.Host))
	if parsed, err := url.Parse(strings.TrimSpace(firstNonEmpty(output.FinalURL, output.URL))); err == nil {
		if host := strings.ToLower(strings.TrimSpace(parsed.Hostname())); host != "" {
			outputHost = host
		}
	}
	if outputHost == "" {
		return database.Asset{}, false
	}
	for _, asset := range eligible {
		if _, exists := processed[asset.ID]; exists {
			continue
		}
		expectedHost := strings.TrimSpace(firstNonEmpty(asset.NormalizedValue, asset.Value))
		if strings.EqualFold(strings.TrimSpace(asset.Kind), "url") {
			if parsed, err := url.Parse(expectedHost); err == nil {
				expectedHost = parsed.Hostname()
			}
		}
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(expectedHost), "."), outputHost) {
			return asset, true
		}
	}
	return database.Asset{}, false
}

func (s *Service) persistHTTPObservation(
	ctx context.Context,
	asset database.Asset,
	profile database.AssetHTTPProfile,
	output httpRequestOutput,
	matchFingerprints bool,
) ([]httpRequestFingerprintSummary, int, error) {
	sanitizedHeader := sanitizeHTTPHeader(output.RawHeader, output.Header)
	headerHash := sha256.Sum256([]byte(sanitizedHeader))
	bodyHash := sha256.Sum256([]byte(output.Body))
	bodyPreview := output.Body
	bodyPreviewTruncated := len(bodyPreview) > 256<<10
	if bodyPreviewTruncated {
		bodyPreview = strings.ToValidUTF8(bodyPreview[:256<<10], "")
	}
	certSANs := append([]string(nil), output.TLS.SubjectAN...)
	certText := strings.Join([]string{
		output.TLS.SubjectDN,
		output.TLS.IssuerDN,
		strings.Join(certSANs, ","),
		output.TLS.NotBefore,
		output.TLS.NotAfter,
	}, " ")
	parsedFinal, _ := url.Parse(profile.FinalURL)
	port := profile.Port
	path := ""
	if parsedFinal != nil {
		path = parsedFinal.EscapedPath()
		if path == "" {
			path = "/"
		}
	}
	observation := database.HTTPObservation{
		ProjectID:            profile.ProjectID,
		AssetID:              asset.ID,
		OwnerUserID:          profile.OwnerUserID,
		ProbeRuleVersion:     database.AssetHTTPProbeRuleVersion,
		InputURL:             asset.Value,
		FinalURL:             profile.FinalURL,
		StatusCode:           profile.StatusCode,
		Title:                profile.Title,
		ContentType:          profile.ContentType,
		Server:               profile.Server,
		Technologies:         append([]string(nil), output.Tech...),
		HeaderSanitized:      sanitizedHeader,
		HeaderSHA256:         hex.EncodeToString(headerHash[:]),
		BodyPreview:          bodyPreview,
		BodyPreviewTruncated: bodyPreviewTruncated,
		BodySHA256:           hex.EncodeToString(bodyHash[:]),
		BodyMMH3:             strings.TrimSpace(firstNonEmpty(output.Hash["body_mmh3"], output.Hash["body_hash"])),
		FaviconMMH3:          strings.TrimSpace(output.IconHash),
		FaviconMD5:           strings.TrimSpace(output.IconMD5),
		FaviconURL:           sanitizeHTTPURLForOutput(output.FaviconURL),
		CertSubject:          strings.TrimSpace(firstNonEmpty(output.TLS.SubjectDN, output.TLS.SubjectCN)),
		CertIssuer:           strings.TrimSpace(firstNonEmpty(output.TLS.IssuerDN, output.TLS.IssuerCN)),
		CertSANs:             certSANs,
		CertText:             certText,
		RedirectChain:        sanitizeHTTPRedirectChain(httpRequestRedirectChain(output, profile.FinalURL)),
		ResponseBytes:        profile.BodyLength,
	}
	saved, err := s.db.SaveHTTPObservation(ctx, observation)
	if err != nil {
		return nil, 0, err
	}
	if !matchFingerprints {
		return []httpRequestFingerprintSummary{}, 0, nil
	}
	service := s.fingerprintService()
	if service == nil {
		return []httpRequestFingerprintSummary{}, 0, nil
	}
	matches := service.Match(fingerprintpkg.Observation{
		Type:         "service",
		Title:        profile.Title,
		Header:       rawHTTPHeaderForFingerprinting(output),
		Body:         output.Body,
		Server:       profile.Server,
		StatusCode:   profile.StatusCode,
		ContentType:  profile.ContentType,
		Protocol:     profile.Scheme,
		Path:         path,
		Port:         port,
		BodyHash:     observation.BodyMMH3,
		IconHash:     observation.FaviconMMH3,
		Cert:         certText,
		Technologies: output.Tech,
	})
	if len(matches) == 0 {
		return []httpRequestFingerprintSummary{}, 0, nil
	}
	dbMatches := make([]database.AssetFingerprintMatch, 0, len(matches))
	summaries := make([]httpRequestFingerprintSummary, 0, len(matches))
	for _, match := range matches {
		dbMatches = append(dbMatches, database.AssetFingerprintMatch{
			Name:          match.Name,
			Category:      match.Category,
			Priority:      match.Priority,
			RuleVersion:   match.Version,
			MatchedFields: match.MatchedFields,
			Evidence:      "字段命中: " + strings.Join(match.MatchedFields, ", "),
		})
		summaries = append(summaries, httpRequestFingerprintSummary{
			Name:          match.Name,
			Category:      match.Category,
			Priority:      match.Priority,
			RuleVersion:   match.Version,
			MatchedFields: match.MatchedFields,
		})
	}
	if err := s.db.UpsertAssetFingerprints(ctx, *saved, dbMatches); err != nil {
		return nil, 0, err
	}
	if len(summaries) > 20 {
		summaries = summaries[:20]
	}
	return summaries, len(matches), nil
}

func (s *Service) fingerprintService() *fingerprintpkg.Service {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.fingerprints
}

func httpRequestRedirectChain(output httpRequestOutput, finalURL string) []database.HTTPRedirectHop {
	result := make([]database.HTTPRedirectHop, 0, len(output.Chain))
	for _, hop := range output.Chain {
		location := strings.TrimSpace(hop.Location)
		if location != "" {
			if resolved := resolveHTTPRequestLocation(hop.RequestURL, location); resolved != "" {
				location = resolved
			}
		}
		result = append(result, database.HTTPRedirectHop{
			URL:        strings.TrimSpace(hop.RequestURL),
			StatusCode: hop.StatusCode,
			Location:   location,
		})
	}
	if len(result) == 0 && strings.TrimSpace(finalURL) != "" {
		result = append(result, database.HTTPRedirectHop{
			URL:        strings.TrimSpace(finalURL),
			StatusCode: output.StatusCode,
		})
	}
	return result
}

func resolveHTTPRequestLocation(baseURL, location string) string {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return ""
	}
	target, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return ""
	}
	return base.ResolveReference(target).String()
}

func sanitizeHTTPHeader(raw string, header map[string]any) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) > 0 {
		sanitized := make([]string, 0, len(lines))
		for _, line := range lines {
			line = strings.TrimRight(line, "\r")
			if strings.TrimSpace(line) == "" {
				sanitized = append(sanitized, "")
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				sanitized = append(sanitized, line)
				continue
			}
			sanitized = append(
				sanitized,
				http.CanonicalHeaderKey(strings.TrimSpace(name))+": "+sanitizeHTTPHeaderValue(name, value),
			)
		}
		if strings.TrimSpace(strings.Join(sanitized, "")) != "" {
			return strings.TrimSpace(strings.Join(sanitized, "\r\n")) + "\r\n"
		}
	}
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines = lines[:0]
	for _, key := range keys {
		lines = append(
			lines,
			http.CanonicalHeaderKey(key)+": "+sanitizeHTTPHeaderValue(key, fmt.Sprint(header[key])),
		)
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func rawHTTPHeaderForFingerprinting(output httpRequestOutput) string {
	if raw := strings.TrimSpace(output.RawHeader); raw != "" {
		return raw
	}
	keys := make([]string, 0, len(output.Header))
	for key := range output.Header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, http.CanonicalHeaderKey(key)+": "+fmt.Sprint(output.Header[key]))
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func sanitizeHTTPHeaderValue(name, value string) string {
	value = strings.TrimSpace(value)
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "location" || normalized == "content-location" {
		return sanitizeHTTPURLForOutput(value)
	}
	if normalized == "set-cookie" || normalized == "set-cookie2" {
		parts := strings.Split(value, ";")
		if len(parts) == 0 {
			return "***"
		}
		cookieName := strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
		if cookieName == "" {
			return "***"
		}
		parts[0] = cookieName + "=***"
		return strings.Join(parts, ";")
	}
	switch normalized {
	case "cookie",
		"authorization",
		"proxy-authorization",
		"x-api-key",
		"x-auth-token",
		"x-csrf-token",
		"x-xsrf-token",
		"x-amz-security-token":
		return "***"
	}
	for _, marker := range []string{
		"authorization", "authentication", "api-key", "apikey", "access-key",
		"auth-token", "session-token", "session-id", "csrf-token", "xsrf-token",
		"credential", "private-key", "secret",
	} {
		if strings.Contains(normalized, marker) {
			return "***"
		}
	}
	return value
}

func sanitizeHTTPRedirectChain(chain []database.HTTPRedirectHop) []database.HTTPRedirectHop {
	result := append([]database.HTTPRedirectHop(nil), chain...)
	for i := range result {
		result[i].URL = sanitizeHTTPURLForOutput(result[i].URL)
		result[i].Location = sanitizeHTTPURLForOutput(result[i].Location)
	}
	return result
}

func sanitizeHTTPURLForOutput(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	parsed.User = nil
	parsed.Fragment = ""
	if parsed.RawQuery != "" {
		query := parsed.Query()
		for key := range query {
			normalized := strings.ToLower(key)
			for _, marker := range []string{
				"token", "secret", "password", "passwd", "apikey", "api_key",
				"access_key", "signature", "sig", "auth", "session", "cookie", "key",
			} {
				if strings.Contains(normalized, marker) {
					query.Set(key, "***")
					break
				}
			}
		}
		parsed.RawQuery = query.Encode()
	}
	return parsed.String()
}

func httpRequestOutputKey(output httpRequestOutput) string {
	for _, value := range []string{output.Input, output.URL, output.FinalURL} {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			return value
		}
	}
	return ""
}
