package database

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssetHTTPProfileMigrationAddsEvidenceRefs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asset-http-profile-migration.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatalf("打开旧数据库失败: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE asset_http_profiles (
		project_id TEXT NOT NULL,
		asset_id TEXT NOT NULL,
		owner_user_id TEXT NOT NULL,
		input_url TEXT NOT NULL DEFAULT '',
		final_url TEXT NOT NULL DEFAULT '',
		scheme TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		port INTEGER NOT NULL DEFAULT 0,
		status_code INTEGER NOT NULL DEFAULT 0,
		title TEXT NOT NULL DEFAULT '',
		body_length INTEGER NOT NULL DEFAULT 0,
		body_hash TEXT NOT NULL DEFAULT '',
		server TEXT NOT NULL DEFAULT '',
		content_type TEXT NOT NULL DEFAULT '',
		redirect_location TEXT NOT NULL DEFAULT '',
		probe_state TEXT NOT NULL DEFAULT 'pending',
		probe_error TEXT NOT NULL DEFAULT '',
		fingerprint TEXT NOT NULL DEFAULT '',
		duplicate_of_asset_id TEXT NOT NULL DEFAULT '',
		priority_score INTEGER NOT NULL DEFAULT 0,
		priority_reason TEXT NOT NULL DEFAULT '',
		probe_rule_version TEXT NOT NULL DEFAULT 'http-profile-v1',
		probed_at INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY(project_id, asset_id)
	)`); err != nil {
		t.Fatalf("创建旧表失败: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO asset_http_profiles (
			project_id, asset_id, owner_user_id, input_url, final_url, scheme, host, port,
			status_code, title, body_length, body_hash, server, content_type,
			redirect_location, probe_state, probe_error, fingerprint, duplicate_of_asset_id,
			priority_score, priority_reason, probe_rule_version, probed_at, created_at, updated_at
		) VALUES (
			'project-v1', 'asset-v1', 'user-1', 'https://admin.example.com',
			'https://admin.example.com', 'https', 'admin.example.com', 443,
			200, 'Admin', 100, 'body-hash', 'nginx', 'text/html',
			'', 'triage_ready', '', 'v1-fingerprint', '',
			0, '', 'http-profile-v1', 1, 1, 1
		)`,
	); err != nil {
		t.Fatalf("写入旧 Profile 失败: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭旧数据库失败: %v", err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatalf("执行迁移失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var count int
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('asset_http_profiles') WHERE name = 'evidence_refs'`,
	).Scan(&count); err != nil {
		t.Fatalf("检查字段失败: %v", err)
	}
	if count != 1 {
		t.Fatalf("asset_http_profiles.evidence_refs 未迁移")
	}
	var score int
	var ruleVersion string
	if err := db.QueryRow(
		`SELECT priority_score, probe_rule_version FROM asset_http_profiles
		 WHERE project_id = ? AND asset_id = ?`,
		"project-v1",
		"asset-v1",
	).Scan(&score, &ruleVersion); err != nil {
		t.Fatalf("读取旧 Profile 评分失败: %v", err)
	}
	if score != 60 || ruleVersion != AssetHTTPProbeRuleVersion {
		t.Fatalf("旧 Profile 未按 v2 重评分: score=%d version=%s", score, ruleVersion)
	}
}

func TestScoreAssetHTTPProfileV2(t *testing.T) {
	tests := []struct {
		name         string
		profile      AssetHTTPProfile
		wantScore    int
		wantReason   string
		rejectReason string
	}{
		{
			name: "high value login page",
			profile: AssetHTTPProfile{
				StatusCode: 200, Title: "Admin Console", BodyLength: 1024,
			},
			wantScore:  60,
			wantReason: "Title 高危关键字 +30",
		},
		{
			name: "forbidden",
			profile: AssetHTTPProfile{
				StatusCode: 403, Title: "Forbidden", BodyLength: 50,
			},
			wantScore:  0,
			wantReason: "HTTP 403 禁止访问 -10",
		},
		{
			name: "not found",
			profile: AssetHTTPProfile{
				StatusCode: 404, Title: "404 Not Found", BodyLength: 5,
			},
			wantScore:  -20,
			wantReason: "Title 错误页 -15",
		},
		{
			name: "keyword word boundary",
			profile: AssetHTTPProfile{
				StatusCode: 200, Title: "Administrator", BodyLength: 100,
			},
			wantScore:    30,
			rejectReason: "Title 高危关键字",
		},
		{
			name: "default nginx page",
			profile: AssetHTTPProfile{
				StatusCode: 200, Title: "Welcome to nginx!", BodyLength: 100,
				Server: "nginx",
			},
			wantScore:  5,
			wantReason: "服务器默认欢迎页 -15",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			score, reason := scoreAssetHTTPProfile(test.profile)
			if score != test.wantScore {
				t.Fatalf("分值错误: got=%d want=%d reason=%s", score, test.wantScore, reason)
			}
			if test.wantReason != "" && !strings.Contains(reason, test.wantReason) {
				t.Fatalf("缺少评分原因 %q: %s", test.wantReason, reason)
			}
			if test.rejectReason != "" && strings.Contains(reason, test.rejectReason) {
				t.Fatalf("不应命中 %q: %s", test.rejectReason, reason)
			}
		})
	}
}

func TestUpsertAssetHTTPProfileSkipsDuplicateRepresentative(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-representative.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-representative", OwnerUserID: "user-1", Name: "代表资产",
		Scope: "same.example", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-representative-root", ProjectID: "project-http-representative",
			OwnerUserID: "user-1", Name: "root", Kind: "url",
			Value: "https://same.example/root", NormalizedValue: "https://same.example/root",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-representative-duplicate", ProjectID: "project-http-representative",
			OwnerUserID: "user-1", Name: "duplicate", Kind: "url",
			Value: "https://same.example/duplicate", NormalizedValue: "https://same.example/duplicate",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-representative-late", ProjectID: "project-http-representative",
			OwnerUserID: "user-1", Name: "late", Kind: "url",
			Value: "https://same.example/late", NormalizedValue: "https://same.example/late",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	save := func(assetID, inputURL string) *AssetHTTPProfile {
		t.Helper()
		profile, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: "project-http-representative", AssetID: assetID, OwnerUserID: "user-1",
			InputURL: inputURL, FinalURL: inputURL, Host: "same.example", Port: 443,
			StatusCode: 200, Title: "same page", BodyLength: 100, BodyHash: "same-body",
			ContentType: "text/html", ProbeState: AssetHTTPProbeReady, ProbedAt: now,
		})
		if err != nil {
			t.Fatalf("写入 HTTP Profile 失败: %v", err)
		}
		return profile
	}
	save("asset-representative-root", "https://same.example/root")
	duplicate := save("asset-representative-duplicate", "https://same.example/duplicate")
	if duplicate.DuplicateOfAsset != "asset-representative-root" {
		t.Fatalf("首个重复资产应指向根资产: %+v", duplicate)
	}
	late := save("asset-representative-late", "https://same.example/late")
	summary, err := db.FinalizeProjectAssetHTTPPortfolio(
		ctx,
		"project-http-representative",
		"user-1",
	)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Representatives != 1 || summary.Duplicates != 2 {
		t.Fatalf("代表资产收敛统计错误: %+v", summary)
	}
	representativeID := ""
	profiles := map[string]*AssetHTTPProfile{}
	for _, assetID := range []string{
		"asset-representative-root",
		"asset-representative-duplicate",
		"asset-representative-late",
	} {
		profile, profileErr := db.GetAssetHTTPProfile(
			ctx,
			"project-http-representative",
			assetID,
		)
		if profileErr != nil || profile == nil {
			t.Fatalf("读取代表资产画像失败 asset=%s: %+v err=%v", assetID, profile, profileErr)
		}
		profiles[assetID] = profile
		if profile.DuplicateOfAsset == "" {
			if representativeID != "" {
				t.Fatalf("同一指纹只能有一个代表资产: first=%s second=%s", representativeID, assetID)
			}
			representativeID = assetID
		}
	}
	if representativeID == "" {
		t.Fatal("同一指纹缺少代表资产")
	}
	for assetID, profile := range profiles {
		if assetID == representativeID {
			continue
		}
		if profile.DuplicateOfAsset != representativeID {
			t.Fatalf("重复资产未指向唯一代表: asset=%s representative=%s profile=%+v", assetID, representativeID, profile)
		}
	}
	if late == nil {
		t.Fatal("后续重复资产画像丢失")
	}
}

func TestAssetHTTPFingerprintUsesResolvedIPAcrossHosts(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-ip-dedupe.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-ip-dedupe", OwnerUserID: "user-1", Name: "IP 去重",
		Scope:  "one.dedupe.example,two.dedupe.example,three.dedupe.example",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for index, value := range []string{
		"one.dedupe.example",
		"two.dedupe.example",
		"three.dedupe.example",
	} {
		if err := db.CreateAsset(ctx, Asset{
			ID:        fmt.Sprintf("asset-ip-dedupe-%d", index+1),
			ProjectID: "project-http-ip-dedupe", OwnerUserID: "user-1",
			Name: value, Kind: "domain", Value: value, NormalizedValue: value,
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	save := func(assetID, finalURL, host, ip string) *AssetHTTPProfile {
		t.Helper()
		profile, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: "project-http-ip-dedupe", AssetID: assetID, OwnerUserID: "user-1",
			InputURL: finalURL, FinalURL: finalURL, Host: host, IP: ip, Port: 443,
			StatusCode: 200, Title: "same page", BodyLength: 100, BodyHash: "same-body",
			ContentType: "text/html", ProbeState: AssetHTTPProbeReady, ProbedAt: now,
			IPVerified: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return profile
	}
	first := save(
		"asset-ip-dedupe-1",
		"https://one.dedupe.example",
		"one.dedupe.example",
		"203.0.113.10",
	)
	second := save(
		"asset-ip-dedupe-2",
		"https://two.dedupe.example",
		"two.dedupe.example",
		"203.0.113.10",
	)
	if first.Fingerprint == "" || second.Fingerprint != first.Fingerprint ||
		second.DuplicateOfAsset != first.AssetID {
		t.Fatalf("相同 IP/端口/响应特征应判定重复: first=%+v second=%+v", first, second)
	}
	third := save(
		"asset-ip-dedupe-3",
		"https://three.dedupe.example",
		"three.dedupe.example",
		"203.0.113.11",
	)
	if third.Fingerprint == first.Fingerprint || third.DuplicateOfAsset != "" {
		t.Fatalf("不同 IP 即使响应相同也不应判定重复: %+v", third)
	}
}

func TestAssetHTTPProfileCompletesHostAndIPForDomainHostURL(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-host-ip.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-host-ip", OwnerUserID: "user-1", Name: "Host 与 IP",
		Scope:  "domain.example,host.example,url.example,203.0.113.20",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-domain-host-ip", ProjectID: "project-host-ip", OwnerUserID: "user-1",
			Name: "domain", Kind: "domain", Value: "domain.example", NormalizedValue: "domain.example",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-url-host-ip", ProjectID: "project-host-ip", OwnerUserID: "user-1",
			Name: "url", Kind: "url", Value: "https://url.example/api?id=1",
			NormalizedValue: "https://url.example/api?id=1",
			Status:          "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-direct-ip-host-ip", ProjectID: "project-host-ip", OwnerUserID: "user-1",
			Name: "ip", Kind: "ip", Value: "203.0.113.20", NormalizedValue: "203.0.113.20",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-host-port", ProjectID: "project-host-ip", OwnerUserID: "user-1",
			Name: "host", Kind: "domain", Value: "host.example", NormalizedValue: "host.example",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE assets SET kind = 'host', value = ?, normalized_value = ?
		 WHERE id = ? AND project_id = ? AND owner_user_id = ?`,
		"host.example:8443",
		"host.example:8443",
		"asset-host-port",
		"project-host-ip",
		"user-1",
	); err != nil {
		t.Fatal(err)
	}
	save := func(assetID, finalURL, host, ip string) *AssetHTTPProfile {
		t.Helper()
		profile, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: "project-host-ip", AssetID: assetID, OwnerUserID: "user-1",
			InputURL: finalURL, FinalURL: finalURL, Host: host, IP: ip,
			StatusCode: 200, Title: "same page", BodyLength: 100, BodyHash: "body",
			ContentType: "text/html", ProbeState: AssetHTTPProbeReady, ProbedAt: now,
			IPVerified: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return profile
	}
	domain := save(
		"asset-domain-host-ip",
		"https://domain.example",
		"",
		"198.51.100.10",
	)
	if domain.Host != "domain.example" || domain.IP != "198.51.100.10" {
		t.Fatalf("域名资产应保存 Host 和解析 IP: %+v", domain)
	}
	hostAsset := save(
		"asset-host-port",
		"https://host.example:8443",
		"",
		"198.51.100.11",
	)
	if hostAsset.Host != "host.example" || hostAsset.IP != "198.51.100.11" ||
		hostAsset.Port != 8443 {
		t.Fatalf("Host 资产应拆分域名、端口并保存解析 IP: %+v", hostAsset)
	}
	urlAsset := save(
		"asset-url-host-ip",
		"https://url.example/api",
		"",
		"198.51.100.12",
	)
	if urlAsset.Host != "url.example" || urlAsset.IP != "198.51.100.12" {
		t.Fatalf("URL 资产应提取域名并保存解析 IP: %+v", urlAsset)
	}
	directIP := save(
		"asset-direct-ip-host-ip",
		"https://203.0.113.20",
		"",
		"198.51.100.99",
	)
	if directIP.Host != "203.0.113.20" || directIP.IP != "203.0.113.20" {
		t.Fatalf("IP 资产应以资产自身 IP 为准: %+v", directIP)
	}
}

func TestAssetHTTPProfileAllowsSameHostHTTPSUpgrade(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-https-upgrade.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-https-upgrade", OwnerUserID: "user-1", Name: "协议升级",
		Scope: "http://redirect.example", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-https-upgrade", ProjectID: "project-https-upgrade",
		OwnerUserID: "user-1", Name: "redirect.example", Kind: "url",
		Value: "http://redirect.example", NormalizedValue: "http://redirect.example",
		Status: "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	profile, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-https-upgrade", AssetID: "asset-https-upgrade",
		OwnerUserID: "user-1", InputURL: "http://redirect.example",
		FinalURL: "https://redirect.example/", Host: "redirect.example",
		IP: "203.0.113.30", IPVerified: true, Port: 443, StatusCode: 403,
		Title: "access denied", BodyLength: 1924, BodyHash: "https-body",
		ProbeState: AssetHTTPProbeReady, ProbedAt: now,
	})
	if err != nil {
		t.Fatalf("同 Host HTTP→HTTPS 跳转不应被拒绝: %v", err)
	}
	if profile.Port != 443 || profile.FinalURL != "https://redirect.example/" ||
		profile.StatusCode != 403 || profile.Title != "access denied" ||
		profile.IP != "203.0.113.30" {
		t.Fatalf("协议升级后的响应字段未保存: %+v", profile)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-https-upgrade", AssetID: "asset-https-upgrade",
		OwnerUserID: "user-1", InputURL: "http://redirect.example",
		FinalURL: "https://other.example/", Host: "other.example",
		Port: 443, StatusCode: 200, ProbeState: AssetHTTPProbeReady, ProbedAt: now,
	}); err == nil {
		t.Fatal("跨 Host 跳转仍应被拒绝")
	}
}

func TestAssetHTTPTriageEligibleRejectsNameOnlyScopeMatch(t *testing.T) {
	base := Asset{
		Kind: "host", Name: "allowed.example", Value: "outside.example:443",
		NormalizedValue: "outside.example:443", Status: "active",
		Source: AssetSourceManual, QualityStatus: AssetQualityValid,
	}
	if assetHTTPTriageEligible("allowed.example", base) {
		t.Fatalf("资产 Name 不应成为网络探测授权依据: %+v", base)
	}
	base.Value = "allowed.example:443"
	base.NormalizedValue = "allowed.example:443"
	if !assetHTTPTriageEligible("allowed.example", base) {
		t.Fatalf("资产实际值为授权 Host 时应允许 Triage: %+v", base)
	}
}

func TestAssetHTTPFingerprintRejectsUnverifiedIPForDedupe(t *testing.T) {
	first := AssetHTTPProfile{
		Host: "one.example", IP: "203.0.113.10", Port: 443, StatusCode: 200,
		Title: "same", BodyLength: 100, BodyHash: "same-body",
		ProbeRuleVersion: AssetHTTPProbeRuleVersion,
	}
	second := first
	second.Host = "two.example"
	if AssetHTTPFingerprint(first) == AssetHTTPFingerprint(second) {
		t.Fatal("未验证 IP 不应让不同 Host 被判定为重复")
	}
	first.IPVerified = true
	second.IPVerified = true
	if AssetHTTPFingerprint(first) != AssetHTTPFingerprint(second) {
		t.Fatal("平台验证的同 IP 响应应保持 IP 维度去重")
	}
}

func TestRescoreLegacyAssetHTTPProfilesRefreshesIncompleteIdentity(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-v4-migration.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-v4-migration", OwnerUserID: "user-1", Name: "画像迁移",
		Scope: "complete.example,reprobe.example", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-profile-complete", ProjectID: "project-http-v4-migration", OwnerUserID: "user-1",
			Name: "complete", Kind: "url", Value: "https://complete.example", NormalizedValue: "https://complete.example",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-profile-reprobe", ProjectID: "project-http-v4-migration", OwnerUserID: "user-1",
			Name: "reprobe", Kind: "url", Value: "https://reprobe.example", NormalizedValue: "https://reprobe.example",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	for _, profile := range []AssetHTTPProfile{
		{
			ProjectID: "project-http-v4-migration", AssetID: "asset-profile-complete", OwnerUserID: "user-1",
			InputURL: "https://complete.example", FinalURL: "https://complete.example",
			Host: "complete.example", IP: "198.51.100.10", Port: 443, StatusCode: 200,
			Title: "complete", BodyLength: 10, BodyHash: "complete-body",
			ProbeState: AssetHTTPProbeReady, ProbeRuleVersion: "http-profile-v3",
			IPVerified: true, ProbedAt: now,
		},
		{
			ProjectID: "project-http-v4-migration", AssetID: "asset-profile-reprobe", OwnerUserID: "user-1",
			InputURL: "https://reprobe.example", FinalURL: "https://reprobe.example",
			Host: "reprobe.example", Port: 443, StatusCode: 200,
			Title: "reprobe", BodyLength: 10, BodyHash: "reprobe-body",
			ProbeState: AssetHTTPProbeReady, ProbeRuleVersion: "http-profile-v3",
			IPVerified: true, ProbedAt: now,
		},
	} {
		if _, err := db.UpsertAssetHTTPProfile(ctx, profile); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.setAppMetadata(ctx, assetHTTPProfileMigrationKey, "http-profile-v3"); err != nil {
		t.Fatal(err)
	}
	if err := db.rescoreLegacyAssetHTTPProfiles(ctx); err != nil {
		t.Fatal(err)
	}
	complete, err := db.GetAssetHTTPProfile(ctx, "project-http-v4-migration", "asset-profile-complete")
	if err != nil {
		t.Fatal(err)
	}
	if complete.ProbeState != AssetHTTPProbeReady ||
		complete.ProbeRuleVersion != AssetHTTPProbeRuleVersion ||
		complete.Fingerprint == "" {
		t.Fatalf("身份完整画像应只刷新版本和指纹，不应重新探测: %+v", complete)
	}
	reprobe, err := db.GetAssetHTTPProfile(ctx, "project-http-v4-migration", "asset-profile-reprobe")
	if err != nil {
		t.Fatal(err)
	}
	if reprobe.ProbeState != AssetHTTPProbeStale || reprobe.Fingerprint != "" {
		t.Fatalf("缺少 IP 的画像应进入 stale 等待重新探测: %+v", reprobe)
	}
	migratedVersion, ok, err := db.getAppMetadata(ctx, assetHTTPProfileMigrationKey)
	if err != nil || !ok || migratedVersion != AssetHTTPProbeRuleVersion {
		t.Fatalf("画像迁移标记错误: value=%q ok=%v err=%v", migratedVersion, ok, err)
	}
}

func TestRepairAssetScreenshotDuplicateCycles(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-cycle.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	project := Project{
		ID: "project-http-cycle", OwnerUserID: "user-1", Name: "循环修复",
		Scope: "cycle.example", Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for index, assetID := range []string{"asset-cycle-a", "asset-cycle-b", "asset-cycle-c"} {
		if err := db.CreateAsset(ctx, Asset{
			ID: assetID, ProjectID: project.ID, OwnerUserID: "user-1",
			Name: assetID, Kind: "url", Value: "https://cycle.example/" + assetID,
			NormalizedValue: "https://cycle.example/" + assetID,
			Status:          "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now.Add(time.Duration(index) * time.Second),
			UpdatedAt: now.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	for _, item := range []struct {
		assetID     string
		duplicateOf string
		createdAt   int64
	}{
		{"asset-cycle-a", "asset-cycle-b", now.Unix()},
		{"asset-cycle-b", "asset-cycle-a", now.Unix() + 1},
		{"asset-cycle-c", "asset-cycle-a", now.Unix() + 2},
	} {
		if _, err := db.ExecContext(
			ctx,
			`INSERT INTO asset_http_profiles (
				project_id, asset_id, owner_user_id, input_url, final_url, host, port,
				status_code, title, body_length, body_hash, content_type, probe_state,
				fingerprint, duplicate_of_asset_id, screenshot_state, created_at, updated_at
			) VALUES (?, ?, 'user-1', ?, ?, 'cycle.example', 443, 200, 'same', 100,
				'same-body', 'text/html', ?, 'same-fingerprint', ?, ?, ?, ?)`,
			project.ID,
			item.assetID,
			"https://cycle.example/"+item.assetID,
			"https://cycle.example/"+item.assetID,
			AssetHTTPProbeReady,
			item.duplicateOf,
			AssetScreenshotPending,
			item.createdAt,
			item.createdAt,
		); err != nil {
			t.Fatalf("写入循环 Profile 失败: %v", err)
		}
	}
	repaired, err := db.RepairAssetScreenshotDuplicateCycles(ctx)
	if err != nil || repaired != 1 {
		t.Fatalf("截图重复链修复失败: repaired=%d err=%v", repaired, err)
	}
	for _, assetID := range []string{"asset-cycle-a", "asset-cycle-b", "asset-cycle-c"} {
		var duplicateOf, screenshotState string
		if err := db.QueryRowContext(
			ctx,
			`SELECT duplicate_of_asset_id, screenshot_state
			 FROM asset_http_profiles
			 WHERE project_id = ? AND asset_id = ?`,
			project.ID,
			assetID,
		).Scan(&duplicateOf, &screenshotState); err != nil {
			t.Fatalf("读取修复结果失败: %v", err)
		}
		if assetID == "asset-cycle-a" {
			if duplicateOf != "" || screenshotState != AssetScreenshotPending {
				t.Fatalf("根资产修复错误: duplicateOf=%s state=%s", duplicateOf, screenshotState)
			}
			continue
		}
		if duplicateOf != "asset-cycle-a" || screenshotState != AssetScreenshotPending {
			t.Fatalf("重复资产修复错误: asset=%s duplicateOf=%s state=%s", assetID, duplicateOf, screenshotState)
		}
	}
}

func TestListAssetsNeedingHTTPTriageIncludesUnknownAndStale(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-pending.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-pending", OwnerUserID: "user-1", Name: "待探测",
		Scope: "in-scope.example.com,host-pending.example.com", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-unknown", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "未知状态", Kind: "url", Value: "https://in-scope.example.com/unknown",
			Status: "unknown", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-stale", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "旧画像", Kind: "url", Value: "https://in-scope.example.com/stale",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-inactive", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "停用资产", Kind: "url", Value: "https://in-scope.example.com/inactive",
			Status: "inactive", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-retry-fresh", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "等待重试", Kind: "url", Value: "https://in-scope.example.com/retry",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-legacy-timeout", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "历史批次超时", Kind: "url", Value: "https://in-scope.example.com/legacy-timeout",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-legacy-failed", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "历史永久失败", Kind: "url", Value: "https://in-scope.example.com/legacy-failed",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-out-of-scope", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "范围外情报", Kind: "url", Value: "https://outside.example.com/",
			Status: "unknown", Source: AssetSourceFOFA, Criticality: "info",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-host-pending", ProjectID: "project-http-pending", OwnerUserID: "user-1",
		Name: "历史 Host", Kind: "domain", Value: "host-pending.example.com",
		NormalizedValue: "host-pending.example.com",
		Status:          "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建 Host 测试资产失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE assets SET kind = 'host', value = ?, normalized_value = ?
		 WHERE id = ? AND project_id = ? AND owner_user_id = ?`,
		"host-pending.example.com:8443",
		"host-pending.example.com:8443",
		"asset-host-pending",
		"project-http-pending",
		"user-1",
	); err != nil {
		t.Fatalf("转换 Host 测试资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-pending", AssetID: "asset-stale", OwnerUserID: "user-1",
		InputURL: "https://in-scope.example.com/stale", FinalURL: "https://in-scope.example.com/stale",
		StatusCode: 200, Title: "旧标题", BodyLength: 100, BodyHash: "stale-body",
		ProbeState: AssetHTTPProbeStale, ProbedAt: now,
	}); err != nil {
		t.Fatalf("写入 stale 画像失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-pending", AssetID: "asset-retry-fresh", OwnerUserID: "user-1",
		InputURL: "https://in-scope.example.com/retry", FinalURL: "https://in-scope.example.com/retry",
		ProbeState: AssetHTTPProbeRetryPending, ProbeError: "batch_timeout", ProbedAt: now,
	}); err != nil {
		t.Fatalf("写入 retry_pending 画像失败: %v", err)
	}
	for _, profile := range []AssetHTTPProfile{
		{
			ProjectID: "project-http-pending", AssetID: "asset-legacy-timeout", OwnerUserID: "user-1",
			InputURL: "https://in-scope.example.com/legacy-timeout", FinalURL: "https://in-scope.example.com/legacy-timeout",
			ProbeState: AssetHTTPProbeFailed, ProbeError: "batch_timeout", ProbedAt: now,
		},
		{
			ProjectID: "project-http-pending", AssetID: "asset-legacy-failed", OwnerUserID: "user-1",
			InputURL: "https://in-scope.example.com/legacy-failed", FinalURL: "https://in-scope.example.com/legacy-failed",
			ProbeState: AssetHTTPProbeFailed, ProbeError: "http_probe_failed", ProbedAt: now,
		},
	} {
		if _, err := db.UpsertAssetHTTPProfile(ctx, profile); err != nil {
			t.Fatalf("写入历史失败画像失败: %v", err)
		}
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles SET updated_at = ?
		 WHERE project_id = ? AND asset_id IN (?, ?)`,
		now.Add(-AssetHTTPProbeRetryDelay-time.Second).Unix(),
		"project-http-pending",
		"asset-legacy-timeout",
		"asset-legacy-failed",
	); err != nil {
		t.Fatalf("更新历史失败时间失败: %v", err)
	}
	items, err := db.ListAssetsNeedingHTTPTriage(
		ctx,
		"project-http-pending",
		"user-1",
		20,
	)
	if err != nil {
		t.Fatalf("读取待探测资产失败: %v", err)
	}
	if len(items) != 4 {
		t.Fatalf("待探测资产数量错误: %+v", items)
	}
	found := map[string]bool{}
	for _, item := range items {
		found[item.ID] = true
	}
	if !found["asset-unknown"] || !found["asset-stale"] ||
		!found["asset-host-pending"] || !found["asset-legacy-timeout"] {
		t.Fatalf("unknown/stale/Host/历史批次超时资产未进入 Triage: %+v", items)
	}
	if found["asset-retry-fresh"] {
		t.Fatalf("未到重试时间的 retry_pending 不应进入 Triage: %+v", items)
	}
	if found["asset-legacy-failed"] {
		t.Fatalf("永久失败的 triage_failed 不应进入 Triage: %+v", items)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles SET updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		now.Add(-AssetHTTPProbeRetryDelay-time.Second).Unix(),
		"project-http-pending",
		"asset-retry-fresh",
	); err != nil {
		t.Fatalf("更新重试时间失败: %v", err)
	}
	items, err = db.ListAssetsNeedingHTTPTriage(
		ctx,
		"project-http-pending",
		"user-1",
		20,
	)
	if err != nil {
		t.Fatalf("读取到期重试资产失败: %v", err)
	}
	found = map[string]bool{}
	for _, item := range items {
		found[item.ID] = true
	}
	if len(items) != 5 || !found["asset-retry-fresh"] || found["asset-legacy-failed"] {
		t.Fatalf("到期的 retry_pending 应重新进入 Triage，永久失败仍应排除: %+v", items)
	}
	targets, err := db.ListProjectsWithPendingHTTPTriage(ctx, "", 10)
	if err != nil || len(targets) != 1 ||
		targets[0].ProjectID != "project-http-pending" ||
		targets[0].OwnerUserID != "user-1" {
		t.Fatalf("后台 Triage 项目扫描错误: %+v err=%v", targets, err)
	}
}

func TestHTTPProfilePromotesUnknownAssetToActive(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-promote.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-promote", OwnerUserID: "user-1", Name: "画像提升",
		Scope: "promote.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	asset := Asset{
		ID: "asset-http-promote", ProjectID: "project-http-promote", OwnerUserID: "user-1",
		Name: "待确认入口", Kind: "url", Value: "https://promote.example.com/",
		Status: "unknown", Source: AssetSourceFOFA, Criticality: "info",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateAsset(ctx, asset); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: asset.ProjectID, AssetID: asset.ID, OwnerUserID: asset.OwnerUserID,
		InputURL: asset.Value, FinalURL: asset.Value, StatusCode: 200,
		Title: "业务系统", BodyLength: 512, BodyHash: "promote-body",
		ProbeState: AssetHTTPProbeReady, ProbedAt: now,
	}); err != nil {
		t.Fatalf("写入 HTTP 画像失败: %v", err)
	}
	stored, err := db.GetAsset(ctx, asset.ID, asset.OwnerUserID)
	if err != nil || stored == nil || stored.Status != "active" {
		t.Fatalf("HTTP Triage 成功后应激活 unknown 资产: %+v err=%v", stored, err)
	}
}

func TestListProjectsWithPendingHTTPTriageUsesCursor(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-cursor.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	for index, projectID := range []string{"pending-a", "pending-b"} {
		if err := db.CreateProject(ctx, Project{
			ID: projectID, OwnerUserID: "user-1", Name: projectID,
			Scope: projectID + ".example.com", Status: "active",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建项目失败: %v", err)
		}
		if err := db.CreateAsset(ctx, Asset{
			ID: "asset-" + projectID, ProjectID: projectID, OwnerUserID: "user-1",
			Name: projectID, Kind: "url", Value: "https://" + projectID + ".example.com/",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now.Add(time.Duration(index) * time.Second), UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	first, err := db.ListProjectsWithPendingHTTPTriage(ctx, "", 1)
	if err != nil || len(first) != 1 || first[0].ProjectID != "pending-a" {
		t.Fatalf("第一页项目错误: %+v err=%v", first, err)
	}
	second, err := db.ListProjectsWithPendingHTTPTriage(ctx, first[0].ProjectID, 1)
	if err != nil || len(second) != 1 || second[0].ProjectID != "pending-b" {
		t.Fatalf("游标后项目错误: %+v err=%v", second, err)
	}
}

func TestSyncHTTPProfileAssetWorkRefreshesPriority(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "http-profile-work-sync.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-sync", OwnerUserID: "user-1", Name: "HTTP 同步",
		Scope: "sync.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-http-sync", ProjectID: "project-http-sync", OwnerUserID: "user-1",
		Name: "同步资产", Kind: "domain", Value: "sync.example.com", Status: "active",
		Source: AssetSourceManual, Criticality: "medium", RiskScore: 0,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-sync", AssetID: "asset-http-sync", OwnerUserID: "user-1",
		FinalURL: "https://sync.example.com", StatusCode: 200, Title: "Admin",
		BodyLength: 100, ProbeState: "triage_ready",
	}); err != nil {
		t.Fatalf("写入 HTTP Profile 失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET priority = 0
		 WHERE project_id = ? AND asset_id = ?`,
		"project-http-sync",
		"asset-http-sync",
	); err != nil {
		t.Fatalf("制造旧优先级失败: %v", err)
	}
	if err := db.syncHTTPProfileAssetWork(ctx); err != nil {
		t.Fatalf("同步 HTTP 工作项失败: %v", err)
	}
	work, err := db.GetProjectAssetWork(ctx, "project-http-sync", "user-1", "asset-http-sync")
	if err != nil || work == nil || work.Priority != 90 {
		t.Fatalf("工作项优先级未刷新: %+v err=%v", work, err)
	}
}
