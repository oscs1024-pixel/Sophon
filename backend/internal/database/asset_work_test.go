package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProjectAssetWorkMigrationAddsFocusBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asset-work-focus-migration.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatalf("打开旧数据库失败: %v", err)
	}
	now := time.Now().UTC().Unix()
	if _, err := raw.Exec(`CREATE TABLE project_asset_work (
		project_id TEXT NOT NULL,
		owner_user_id TEXT NOT NULL,
		asset_id TEXT NOT NULL,
		authorization_state TEXT NOT NULL DEFAULT 'discovered',
		work_state TEXT NOT NULL DEFAULT 'queued',
		priority INTEGER NOT NULL DEFAULT 0,
		state_reason TEXT NOT NULL DEFAULT '',
		lease_owner TEXT NOT NULL DEFAULT '',
		lease_conversation_id TEXT NOT NULL DEFAULT '',
		lease_until INTEGER NOT NULL DEFAULT 0,
		last_progress_at INTEGER NOT NULL DEFAULT 0,
		closeout_reason TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY (project_id, asset_id)
	)`); err != nil {
		t.Fatalf("创建旧工作项表失败: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO project_asset_work (
			project_id, owner_user_id, asset_id, authorization_state, work_state,
			created_at, updated_at
		) VALUES ('project-migration', 'user-1', 'asset-migration', 'authorized', 'testing', ?, ?)`,
		now-60,
		now,
	); err != nil {
		t.Fatalf("写入旧工作项失败: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭旧数据库失败: %v", err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatalf("执行迁移失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var focusStartedAt int64
	if err := db.QueryRow(
		`SELECT focus_started_at FROM project_asset_work
		 WHERE project_id = ? AND asset_id = ?`,
		"project-migration",
		"asset-migration",
	).Scan(&focusStartedAt); err != nil {
		t.Fatalf("读取预算起始时间失败: %v", err)
	}
	if focusStartedAt != now {
		t.Fatalf("运行中资产预算起始时间未初始化: got=%d want=%d", focusStartedAt, now)
	}
}

func markProjectAssetsHTTPReady(
	t *testing.T,
	db *DB,
	projectID string,
	ownerUserID string,
) {
	t.Helper()
	now := time.Now().UTC().Unix()
	if _, err := db.ExecContext(
		context.Background(),
		`INSERT INTO asset_http_profiles (
			project_id, asset_id, owner_user_id, probe_state, probe_rule_version,
			created_at, updated_at
		)
		SELECT project_id, id, owner_user_id, ?, ?, ?, ?
		FROM assets
		WHERE project_id = ? AND owner_user_id = ?
		  AND LOWER(TRIM(kind)) IN ('url', 'domain', 'ip', 'host')
		ON CONFLICT(project_id, asset_id) DO UPDATE SET
			probe_state = excluded.probe_state,
			probe_rule_version = excluded.probe_rule_version,
			updated_at = excluded.updated_at`,
		AssetHTTPProbeReady,
		AssetHTTPProbeRuleVersion,
		now,
		now,
		projectID,
		ownerUserID,
	); err != nil {
		t.Fatalf("标记资产 HTTP 探测完成失败: %v", err)
	}
}

func TestProjectAssetWorkClaimAndFocusSwitchRequireHTTPReadyProfile(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-http-gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-gate", OwnerUserID: "user-1", Name: "HTTP 门禁",
		Scope: "one.http-gate.example\ntwo.http-gate.example", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-http-gate-one", ProjectID: "project-http-gate", OwnerUserID: "user-1",
			Name: "one", Kind: "domain", Value: "one.http-gate.example",
			NormalizedValue: "one.http-gate.example", Status: "active",
			Source: AssetSourceManual, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-http-gate-two", ProjectID: "project-http-gate", OwnerUserID: "user-1",
			Name: "two", Kind: "domain", Value: "two.http-gate.example",
			NormalizedValue: "two.http-gate.example", Status: "active",
			Source: AssetSourceManual, Criticality: "low", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-http-gate", "user-1"); err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimNextProjectAssetWork(
		ctx, "project-http-gate", "user-1", "conv-http-gate", "run-http-gate", time.Minute,
	)
	if err != nil || claimed != nil {
		t.Fatalf("没有 HTTP Profile 的资产不应被领取: claimed=%+v err=%v", claimed, err)
	}
	blocked, err := db.GetProjectAssetWork(
		ctx, "project-http-gate", "user-1", "asset-http-gate-one",
	)
	if err != nil || blocked == nil ||
		blocked.WorkState != AssetWorkBlocked ||
		blocked.StateReason != assetHTTPProbeWaitReason {
		t.Fatalf("未探测资产应处于等待探测状态: %+v err=%v", blocked, err)
	}
	if _, _, err := db.SwitchProjectAssetFocus(
		ctx,
		"project-http-gate",
		"user-1",
		"conv-http-gate",
		"run-http-gate",
		"",
		"asset-http-gate-one",
		"优先测试未探测资产",
		time.Minute,
	); err == nil {
		t.Fatal("主 Agent 不应切换到未完成 HTTP 探测的资产")
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-gate", AssetID: "asset-http-gate-one", OwnerUserID: "user-1",
		InputURL: "https://one.http-gate.example", FinalURL: "https://one.http-gate.example",
		StatusCode: 200, Title: "ready", BodyLength: 10, BodyHash: "ready",
		ProbeState: AssetHTTPProbeStale, ProbedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-http-gate", "user-1"); err != nil {
		t.Fatal(err)
	}
	claimed, err = db.ClaimNextProjectAssetWork(
		ctx, "project-http-gate", "user-1", "conv-http-gate", "run-http-gate", time.Minute,
	)
	if err != nil || claimed != nil {
		t.Fatalf("stale 画像不应放行资产领取: claimed=%+v err=%v", claimed, err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-gate", AssetID: "asset-http-gate-one", OwnerUserID: "user-1",
		InputURL: "https://one.http-gate.example", FinalURL: "https://one.http-gate.example",
		StatusCode: 200, Title: "ready", BodyLength: 10, BodyHash: "ready",
		ProbeState: AssetHTTPProbeReady, ProbedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-http-gate", "user-1"); err != nil {
		t.Fatal(err)
	}
	claimed, err = db.ClaimNextProjectAssetWork(
		ctx, "project-http-gate", "user-1", "conv-http-gate", "run-http-gate", time.Minute,
	)
	if err != nil || claimed == nil || claimed.AssetID != "asset-http-gate-one" {
		t.Fatalf("triage_ready 后应恢复领取: claimed=%+v err=%v", claimed, err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-gate", AssetID: "asset-http-gate-two", OwnerUserID: "user-1",
		InputURL: "https://two.http-gate.example", FinalURL: "https://two.http-gate.example",
		StatusCode: 200, Title: "target", BodyLength: 10, BodyHash: "target",
		ProbeState: AssetHTTPProbeReady, ProbedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-http-gate", "user-1"); err != nil {
		t.Fatal(err)
	}
	switched, _, err := db.SwitchProjectAssetFocus(
		ctx,
		"project-http-gate",
		"user-1",
		"conv-http-gate",
		"run-http-gate",
		"asset-http-gate-one",
		"asset-http-gate-two",
		"切换到已探测资产",
		time.Minute,
	)
	if err != nil || switched == nil || switched.AssetID != "asset-http-gate-two" {
		t.Fatalf("已探测资产应允许主 Agent 切换: claimed=%+v err=%v", switched, err)
	}
}

func TestProjectAssetWorkSkipsHTTPProfileDuplicates(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-http-duplicate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-duplicate", OwnerUserID: "user-1", Name: "HTTP 重复页面",
		Scope:  "one.duplicate-gate.example\ntwo.duplicate-gate.example",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-http-duplicate-one", ProjectID: "project-http-duplicate",
			OwnerUserID: "user-1", Name: "one", Kind: "domain",
			Value: "one.duplicate-gate.example", NormalizedValue: "one.duplicate-gate.example",
			Status: "active", Source: AssetSourceManual, Criticality: "high",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-http-duplicate-two", ProjectID: "project-http-duplicate",
			OwnerUserID: "user-1", Name: "two", Kind: "domain",
			Value: "two.duplicate-gate.example", NormalizedValue: "two.duplicate-gate.example",
			Status: "active", Source: AssetSourceManual, Criticality: "high",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	save := func(assetID, host, ip, bodyHash string) *AssetHTTPProfile {
		t.Helper()
		profile, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: "project-http-duplicate", AssetID: assetID, OwnerUserID: "user-1",
			InputURL: "https://" + host, FinalURL: "https://" + host,
			IP: ip, Port: 443, StatusCode: 200, Title: "same",
			BodyLength: 10, BodyHash: bodyHash, ProbeState: AssetHTTPProbeReady,
			ProbedAt: now, IPVerified: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return profile
	}
	save(
		"asset-http-duplicate-one",
		"one.duplicate-gate.example",
		"203.0.113.10",
		"same-body",
	)
	duplicate := save(
		"asset-http-duplicate-two",
		"two.duplicate-gate.example",
		"203.0.113.10",
		"same-body",
	)
	if duplicate.DuplicateOfAsset != "asset-http-duplicate-one" {
		t.Fatalf("测试画像未形成重复关系: %+v", duplicate)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-http-duplicate", "user-1"); err != nil {
		t.Fatal(err)
	}
	overview, _, err := db.ListProjectAssetOverview(
		ctx,
		"project-http-duplicate",
		"user-1",
		AssetOverviewFilter{Limit: 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	duplicateState := ""
	for _, item := range overview {
		if item.ID == "asset-http-duplicate-two" {
			duplicateState = item.WorkState
		}
	}
	if duplicateState != AssetWorkDerived {
		t.Fatalf("相同指纹页面应在总览中标记为派生: %q", duplicateState)
	}
	claimed, err := db.ClaimNextProjectAssetWork(
		ctx, "project-http-duplicate", "user-1", "conv-http-duplicate", "run-http-duplicate", time.Minute,
	)
	if err != nil || claimed == nil || claimed.AssetID != "asset-http-duplicate-one" {
		t.Fatalf("应只领取重复页面代表资产: %+v err=%v", claimed, err)
	}
	save(
		"asset-http-duplicate-two",
		"two.duplicate-gate.example",
		"203.0.113.11",
		"different-body",
	)
	if err := db.SyncProjectAssetWork(ctx, "project-http-duplicate", "user-1"); err != nil {
		t.Fatal(err)
	}
	duplicateWork, err := db.GetProjectAssetWork(
		ctx, "project-http-duplicate", "user-1", "asset-http-duplicate-two",
	)
	if err != nil || duplicateWork == nil || duplicateWork.WorkState != AssetWorkQueued {
		t.Fatalf("画像不再重复后应恢复排队: %+v err=%v", duplicateWork, err)
	}
}

func TestProjectAssetWorkRepairsIntraGroupRepresentativeDuplicate(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-in-group-representative.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	projectID := "project-in-group-representative"
	host := "mperformance.oa.example.com"
	if err := db.CreateProject(ctx, Project{
		ID: projectID, OwnerUserID: "user-1", Name: "组内代表修复",
		Scope: host, Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	assets := []Asset{
		{
			ID: "asset-mperformance-domain", ProjectID: projectID, OwnerUserID: "user-1",
			Name: host, Kind: "domain", Value: host, NormalizedValue: host,
			QualityStatus: AssetQualityCrossTypeDuplicate, Status: "active",
			Source: AssetSourceScope, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-mperformance-http", ProjectID: projectID, OwnerUserID: "user-1",
			Name: "http://" + host, Kind: "url", Value: "http://" + host,
			NormalizedValue: "http://" + host, QualityStatus: AssetQualityValid,
			Status: "active", Source: AssetSourceScope, Criticality: "high",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-mperformance-https", ProjectID: projectID, OwnerUserID: "user-1",
			Name: "https://" + host, Kind: "url", Value: "https://" + host,
			NormalizedValue: "https://" + host, QualityStatus: AssetQualityValid,
			Status: "active", Source: AssetSourceScope, Criticality: "high",
			CreatedAt: now, UpdatedAt: now,
		},
	}
	for _, asset := range assets {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE assets SET quality_status = ? WHERE id = ?`,
		AssetQualityCrossTypeDuplicate,
		"asset-mperformance-domain",
	); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, "user-1"); err != nil {
		t.Fatal(err)
	}
	save := func(assetID, inputURL string, port int, bodyHash string) *AssetHTTPProfile {
		t.Helper()
		profile, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: projectID, AssetID: assetID, OwnerUserID: "user-1",
			InputURL: inputURL, FinalURL: "https://" + host,
			Host: host, IP: "203.0.113.88", Port: port,
			StatusCode: 403, Title: "一线绩效", BodyLength: 699,
			BodyHash: bodyHash, ProbeState: AssetHTTPProbeReady,
			ProbedAt: now, IPVerified: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return profile
	}
	save("asset-mperformance-domain", host, 443, "same-page")
	httpsProfile := save(
		"asset-mperformance-https",
		"https://"+host,
		443,
		"same-page",
	)
	if httpsProfile.DuplicateOfAsset != "asset-mperformance-domain" {
		t.Fatalf("测试前置条件错误，HTTPS 未形成组内旧重复关系: %+v", httpsProfile)
	}
	save("asset-mperformance-http", "http://"+host, 80, "same-page")

	summary, err := db.FinalizeProjectAssetHTTPPortfolio(ctx, projectID, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if summary.Representatives != 2 || summary.Duplicates != 1 {
		t.Fatalf("HTTP 代表选举结果错误: %+v", summary)
	}
	httpsProfile, err = db.GetAssetHTTPProfile(ctx, projectID, "asset-mperformance-https")
	if err != nil || httpsProfile == nil || httpsProfile.DuplicateOfAsset != "" {
		t.Fatalf("Finalize 后 HTTPS 应成为代表: %+v err=%v", httpsProfile, err)
	}

	if err := db.SyncProjectAssetWork(ctx, projectID, "user-1"); err != nil {
		t.Fatal(err)
	}
	httpsProfile, err = db.GetAssetHTTPProfile(ctx, projectID, "asset-mperformance-https")
	if err != nil || httpsProfile == nil || httpsProfile.DuplicateOfAsset != "" {
		t.Fatalf("组代表资产的旧组内重复关系未清除: %+v err=%v", httpsProfile, err)
	}
	readyIDs, err := db.ListReadyRepresentativeAssetIDs(ctx, projectID, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	readyByID := map[string]bool{}
	for _, assetID := range readyIDs {
		readyByID[assetID] = true
	}
	if !readyByID["asset-mperformance-https"] || !readyByID["asset-mperformance-http"] {
		t.Fatalf("指纹不同的 HTTP/HTTPS 都应可测试: %v", readyIDs)
	}
	items, total, err := db.ListProjectAssetOverview(
		ctx,
		projectID,
		"user-1",
		AssetOverviewFilter{Limit: 20},
	)
	if err != nil || total != 2 {
		t.Fatalf("读取资产总览失败: total=%d err=%v", total, err)
	}
	stateByID := map[string]string{}
	for _, item := range items {
		stateByID[item.ID] = item.WorkState
	}
	if stateByID["asset-mperformance-https"] != AssetWorkQueued ||
		stateByID["asset-mperformance-http"] != AssetWorkQueued {
		t.Fatalf("指纹不同的 HTTP/HTTPS 不应互相判重: %+v", stateByID)
	}
	domainWork, err := db.GetProjectAssetWork(
		ctx,
		projectID,
		"user-1",
		"asset-mperformance-domain",
	)
	if err != nil || domainWork == nil || domainWork.WorkState != AssetWorkDerived {
		t.Fatalf("探测前创建的非代表工作行应收敛为 derived: %+v err=%v", domainWork, err)
	}
	if !strings.Contains(domainWork.StateReason, "https://"+host) {
		t.Fatalf("非代表工作行缺少代表资产说明: %+v", domainWork)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET work_state = ?, state_reason = ? WHERE project_id = ? AND asset_id = ?`,
		AssetWorkComplete,
		"已有完整测试记录",
		projectID,
		"asset-mperformance-domain",
	); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, "user-1"); err != nil {
		t.Fatal(err)
	}
	domainWork, err = db.GetProjectAssetWork(
		ctx,
		projectID,
		"user-1",
		"asset-mperformance-domain",
	)
	if err != nil || domainWork == nil ||
		domainWork.WorkState != AssetWorkComplete ||
		domainWork.StateReason != "已有完整测试记录" {
		t.Fatalf("非代表完成记录不应被 derived 覆盖: %+v err=%v", domainWork, err)
	}
}

func TestProjectAssetWorkDoesNotDedupeBeforeHTTPProbe(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-before-http-probe.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	projectID := "project-before-http-probe"
	host := "preprobe.example"
	if err := db.CreateProject(ctx, Project{
		ID: projectID, OwnerUserID: "user-1", Name: "探测前不判重",
		Scope: host, Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-preprobe-domain", ProjectID: projectID, OwnerUserID: "user-1",
			Name: host, Kind: "domain", Value: host, NormalizedValue: host,
			Status: "active", Source: AssetSourceScope, Criticality: "high",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-preprobe-http", ProjectID: projectID, OwnerUserID: "user-1",
			Name: "http://" + host, Kind: "url", Value: "http://" + host,
			NormalizedValue: "http://" + host, Status: "active",
			Source: AssetSourceScope, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-preprobe-https", ProjectID: projectID, OwnerUserID: "user-1",
			Name: "https://" + host, Kind: "url", Value: "https://" + host,
			NormalizedValue: "https://" + host, Status: "active",
			Source: AssetSourceScope, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, "user-1"); err != nil {
		t.Fatal(err)
	}
	work, err := db.ListProjectAssetWork(ctx, projectID, "user-1")
	if err != nil || len(work) != 3 {
		t.Fatalf("探测前每条资产都应保留独立工作项: total=%d err=%v", len(work), err)
	}
	for _, item := range work {
		if item.WorkState != AssetWorkBlocked ||
			item.StateReason != assetHTTPProbeWaitReason {
			t.Fatalf("探测前资产不应判重: %+v", item)
		}
	}
	pending, err := db.ListAssetsNeedingHTTPTriage(ctx, projectID, "user-1", 10)
	if err != nil || len(pending) != 3 {
		t.Fatalf("探测前三条资产都应进入 Triage: total=%d err=%v", len(pending), err)
	}
}

func TestProjectAssetWorkReportsHTTPProbeFailureReason(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-probe-reason.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	projectID := "project-probe-reason"
	assetID := "asset-probe-reason"
	if err := db.CreateProject(ctx, Project{
		ID: projectID, OwnerUserID: "user-1", Name: "探测原因",
		Scope: "probe-reason.example", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "https://probe-reason.example", Kind: "url",
		Value: "https://probe-reason.example", Status: "active",
		Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: projectID, AssetID: assetID, OwnerUserID: "user-1",
		InputURL: "https://probe-reason.example", FinalURL: "https://probe-reason.example",
		ProbeState: AssetHTTPProbeFailed, ProbeError: "HTTP 探测未返回该资产",
		ProbedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, "user-1"); err != nil {
		t.Fatal(err)
	}
	work, err := db.GetProjectAssetWork(ctx, projectID, "user-1", assetID)
	if err != nil || work == nil {
		t.Fatalf("读取工作项失败: %+v err=%v", work, err)
	}
	if work.WorkState != AssetWorkBlocked ||
		!strings.Contains(work.StateReason, "HTTP 探测失败") ||
		!strings.Contains(work.StateReason, "HTTP 探测未返回该资产") {
		t.Fatalf("失败 Profile 应显示探测失败原因: %+v", work)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: projectID, AssetID: assetID, OwnerUserID: "user-1",
		InputURL: "https://probe-reason.example", FinalURL: "https://probe-reason.example",
		ProbeState: AssetHTTPProbeRetryPending, ProbeError: "batch_timeout",
		ProbedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, "user-1"); err != nil {
		t.Fatal(err)
	}
	work, err = db.GetProjectAssetWork(ctx, projectID, "user-1", assetID)
	if err != nil || work == nil || work.StateReason != "等待 HTTP 探测重试" {
		t.Fatalf("重试等待状态原因错误: %+v err=%v", work, err)
	}
}

func TestFinalizeProjectAssetHTTPPortfolioReelectsRepresentative(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-portfolio-reelect.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-portfolio-reelect", OwnerUserID: "user-1", Name: "代表重选",
		Scope:  "https://first.portfolio.example/path\nhttps://root.portfolio.example\nhttps://third.portfolio.example/deep",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for index, asset := range []Asset{
		{
			ID: "asset-portfolio-first", Value: "https://first.portfolio.example/path",
			NormalizedValue: "https://first.portfolio.example/path", Name: "first",
		},
		{
			ID: "asset-portfolio-root", Value: "https://root.portfolio.example",
			NormalizedValue: "https://root.portfolio.example", Name: "root",
		},
		{
			ID: "asset-portfolio-third", Value: "https://third.portfolio.example/deep",
			NormalizedValue: "https://third.portfolio.example/deep", Name: "third",
		},
	} {
		asset.ProjectID = "project-portfolio-reelect"
		asset.OwnerUserID = "user-1"
		asset.Kind = "url"
		asset.Status = "active"
		asset.Source = AssetSourceManual
		asset.Criticality = "medium"
		asset.CreatedAt = now.Add(time.Duration(index) * time.Second)
		asset.UpdatedAt = asset.CreatedAt
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	save := func(assetID, finalURL string, probeState string) {
		t.Helper()
		if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: "project-portfolio-reelect", AssetID: assetID, OwnerUserID: "user-1",
			InputURL: finalURL, FinalURL: finalURL, IP: "203.0.113.50",
			Port: 443, StatusCode: 200, Title: "same page", BodyLength: 10,
			BodyHash: "same-page", ProbeState: probeState, ProbedAt: now,
			IPVerified: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	save("asset-portfolio-first", "https://first.portfolio.example/path", AssetHTTPProbeReady)
	save("asset-portfolio-root", "https://root.portfolio.example", AssetHTTPProbeReady)
	save("asset-portfolio-third", "https://third.portfolio.example/deep", AssetHTTPProbeReady)
	summary, err := db.FinalizeProjectAssetHTTPPortfolio(
		ctx,
		"project-portfolio-reelect",
		"user-1",
	)
	if err != nil || summary.Duplicates != 2 {
		t.Fatalf("资产组合收敛失败: summary=%+v err=%v", summary, err)
	}
	rootProfile, err := db.GetAssetHTTPProfile(
		ctx, "project-portfolio-reelect", "asset-portfolio-root",
	)
	if err != nil || rootProfile == nil || rootProfile.DuplicateOfAsset != "" {
		t.Fatalf("根路径资产应成为代表: %+v err=%v", rootProfile, err)
	}
	overview, _, err := db.ListProjectAssetOverview(
		ctx,
		"project-portfolio-reelect",
		"user-1",
		AssetOverviewFilter{Limit: 20},
	)
	if err != nil {
		t.Fatal(err)
	}
	stateByID := map[string]string{}
	for _, item := range overview {
		stateByID[item.ID] = item.WorkState
	}
	for _, assetID := range []string{"asset-portfolio-first", "asset-portfolio-third"} {
		if stateByID[assetID] != AssetWorkDerived {
			t.Fatalf("重复页面资产应为 derived: asset=%s state=%s", assetID, stateByID[assetID])
		}
	}
	save("asset-portfolio-root", "https://root.portfolio.example", AssetHTTPProbeStale)
	summary, err = db.FinalizeProjectAssetHTTPPortfolio(
		ctx,
		"project-portfolio-reelect",
		"user-1",
	)
	if err != nil || summary.Representatives != 1 || summary.Duplicates != 1 {
		t.Fatalf("代表失效后重选失败: summary=%+v err=%v", summary, err)
	}
	firstProfile, err := db.GetAssetHTTPProfile(
		ctx, "project-portfolio-reelect", "asset-portfolio-first",
	)
	if err != nil || firstProfile == nil ||
		firstProfile.DuplicateOfAsset != "" ||
		firstProfile.ProbeState != AssetHTTPProbeReady {
		t.Fatalf("新代表选举错误: %+v err=%v", firstProfile, err)
	}
	rootWork, err := db.GetProjectAssetWork(
		ctx, "project-portfolio-reelect", "user-1", "asset-portfolio-root",
	)
	if err != nil || rootWork == nil ||
		rootWork.WorkState != AssetWorkBlocked ||
		rootWork.StateReason != assetHTTPProbeWaitReason {
		t.Fatalf("失效代表应等待重新探测: %+v err=%v", rootWork, err)
	}
}

func TestFinalizeProjectAssetHTTPPortfolioTransfersRepresentativeWork(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-portfolio-transfer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	const (
		projectID  = "project-portfolio-transfer"
		oldAssetID = "asset-portfolio-transfer-old"
		newAssetID = "asset-portfolio-transfer-new"
	)
	if err := db.CreateProject(ctx, Project{
		ID: projectID, OwnerUserID: "user-1", Name: "代表迁移",
		Scope:  "https://old.transfer.example/deep\nhttps://new.transfer.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for index, asset := range []Asset{
		{
			ID: oldAssetID, Name: "old", Value: "https://old.transfer.example/deep",
			NormalizedValue: "https://old.transfer.example/deep",
		},
		{
			ID: newAssetID, Name: "new", Value: "https://new.transfer.example/",
			NormalizedValue: "https://new.transfer.example/",
		},
	} {
		asset.ProjectID = projectID
		asset.OwnerUserID = "user-1"
		asset.Kind = "url"
		asset.Status = "active"
		asset.Source = AssetSourceManual
		asset.Criticality = "medium"
		asset.CreatedAt = now.Add(time.Duration(index) * time.Second)
		asset.UpdatedAt = asset.CreatedAt
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	saveProfile := func(assetID, finalURL string) {
		t.Helper()
		if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: projectID, AssetID: assetID, OwnerUserID: "user-1",
			InputURL: finalURL, FinalURL: finalURL, IP: "203.0.113.88",
			Port: 443, StatusCode: 200, Title: "same transfer page",
			BodyLength: 20, BodyHash: "same-transfer-body",
			ProbeState: AssetHTTPProbeReady, ProbedAt: now, IPVerified: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	saveProfile(oldAssetID, "https://old.transfer.example/deep")
	if _, err := db.FinalizeProjectAssetHTTPPortfolio(ctx, projectID, "user-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, priority = 95, lease_owner = ?, lease_conversation_id = ?,
		     lease_until = ?, focus_started_at = ?, updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		AssetWorkTesting,
		"conversation-transfer",
		"conversation-transfer",
		now.Add(time.Hour).Unix(),
		now.Unix(),
		now.Unix(),
		projectID,
		oldAssetID,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertProjectFact(ctx, ProjectFact{
		ID: "fact-portfolio-transfer", ProjectID: projectID, AssetID: oldAssetID,
		FactType: "target", Key: "target/transfer",
		Summary: "迁移事实", Body: "代表资产迁移事实", Evidence: "HTTP 200",
		Confidence: 95, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID: "hypothesis-portfolio-transfer", ProjectID: projectID, AssetID: oldAssetID,
		Dimension: "代表迁移中的进行中测试", Technique: "http",
		Status: "running", ExecutionState: ProjectExecutionRunning,
		OutcomeState: ProjectOutcomeUnknown, IntentID: "intent-portfolio-transfer",
		Required: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProjectGraphNode(ctx, GraphNode{
		ID: "intent-portfolio-transfer", ProjectID: projectID, Kind: "intent",
		Title: "代表迁移中的进行中测试", Status: "running", AssetID: oldAssetID,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(
		ctx,
		`INSERT INTO vulnerabilities (
			id, project_id, asset_id, owner_user_id, title, severity, status,
			evidence, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, 'high', 'confirmed', ?, ?, ?)`,
		"finding-portfolio-transfer",
		projectID,
		oldAssetID,
		"user-1",
		"代表迁移漏洞",
		"HTTP 200 证据",
		now.Unix(),
		now.Unix(),
	); err != nil {
		t.Fatal(err)
	}

	saveProfile(newAssetID, "https://new.transfer.example/")
	summary, err := db.FinalizeProjectAssetHTTPPortfolio(ctx, projectID, "user-1")
	if err != nil || summary.Representatives != 1 || summary.Duplicates != 1 {
		t.Fatalf("代表资产收敛失败: summary=%+v err=%v", summary, err)
	}
	oldProfile, err := db.GetAssetHTTPProfile(ctx, projectID, oldAssetID)
	if err != nil || oldProfile == nil || oldProfile.DuplicateOfAsset != newAssetID {
		t.Fatalf("旧代表未转为重复: %+v err=%v", oldProfile, err)
	}
	oldWork, err := db.GetProjectAssetWork(ctx, projectID, "user-1", oldAssetID)
	if err != nil || oldWork == nil || oldWork.WorkState != AssetWorkDerived ||
		oldWork.LeaseOwner != "" || oldWork.LeaseConversationID != "" {
		t.Fatalf("旧代表工作未释放: %+v err=%v", oldWork, err)
	}
	newWork, err := db.GetProjectAssetWork(ctx, projectID, "user-1", newAssetID)
	if err != nil || newWork == nil || newWork.WorkState != AssetWorkTesting ||
		newWork.Priority != 95 || newWork.LeaseOwner != "conversation-transfer" {
		t.Fatalf("新代表未继承工作状态: %+v err=%v", newWork, err)
	}
	hypothesis, err := db.GetProjectTestResultByID(ctx, projectID, "hypothesis-portfolio-transfer")
	if err != nil || hypothesis == nil || hypothesis.AssetID != newAssetID ||
		hypothesis.Status != "paused" || hypothesis.ExecutionState != ProjectExecutionPaused {
		t.Fatalf("未完成 Hypothesis 未迁移: %+v err=%v", hypothesis, err)
	}
	fact, err := db.GetProjectFactByID(ctx, projectID, "fact-portfolio-transfer")
	if err != nil || fact == nil || fact.AssetID != newAssetID {
		t.Fatalf("Fact 未迁移: %+v err=%v", fact, err)
	}
	var findingAssetID, nodeAssetID string
	if err := db.QueryRowContext(
		ctx,
		`SELECT asset_id FROM vulnerabilities WHERE id = 'finding-portfolio-transfer'`,
	).Scan(&findingAssetID); err != nil {
		t.Fatal(err)
	}
	if findingAssetID != newAssetID {
		t.Fatalf("Finding 未迁移: %s", findingAssetID)
	}
	if err := db.QueryRowContext(
		ctx,
		`SELECT asset_id FROM project_graph_nodes WHERE id = 'intent-portfolio-transfer'`,
	).Scan(&nodeAssetID); err != nil {
		t.Fatal(err)
	}
	if nodeAssetID != newAssetID {
		t.Fatalf("GraphNode 未迁移: %s", nodeAssetID)
	}
}

func TestProjectAssetWorkClaimsOnlyAuthorizedAssets(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-work",
		OwnerUserID: "user-1",
		Name:        "资产队列",
		Scope:       "example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-authorized", ProjectID: "project-work", OwnerUserID: "user-1",
			Name: "授权资产", Kind: "domain", Value: "example.com", Status: "active",
			Source: AssetSourceManual, CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-discovered", ProjectID: "project-work", OwnerUserID: "user-1",
			Name: "外部资产", Kind: "domain", Value: "outside.example.net", Status: "active",
			Source: AssetSourceAgent, CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-work", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-work", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	work, err := db.ListProjectAssetWork(ctx, "project-work", "user-1")
	if err != nil {
		t.Fatalf("读取资产队列失败: %v", err)
	}
	if len(work) != 2 {
		t.Fatalf("资产工作项数量错误: %+v", work)
	}
	authorized, err := db.GetProjectAssetWork(ctx, "project-work", "user-1", "asset-authorized")
	if err != nil || authorized == nil || authorized.AuthorizationState != AssetAuthorizationAuthorized {
		t.Fatalf("授权资产状态错误: %+v err=%v", authorized, err)
	}
	discovered, err := db.GetProjectAssetWork(ctx, "project-work", "user-1", "asset-discovered")
	if err != nil || discovered == nil || discovered.AuthorizationState != AssetAuthorizationDiscovered {
		t.Fatalf("外部资产状态错误: %+v err=%v", discovered, err)
	}

	claimed, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-work",
		"user-1",
		"conv-1",
		"run-1",
		time.Minute,
	)
	if err != nil {
		t.Fatalf("领取资产失败: %v", err)
	}
	if claimed == nil || claimed.AssetID != "asset-authorized" || claimed.WorkState != AssetWorkActive {
		t.Fatalf("领取结果错误: %+v", claimed)
	}
	second, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-work",
		"user-1",
		"conv-2",
		"run-2",
		time.Minute,
	)
	if err != nil {
		t.Fatalf("第二次领取失败: %v", err)
	}
	if second != nil {
		t.Fatalf("已租出的授权资产不应被重复领取: %+v", second)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET lease_until = ? WHERE project_id = ? AND asset_id = ?`,
		now.Add(-time.Minute).Unix(),
		"project-work",
		"asset-authorized",
	); err != nil {
		t.Fatalf("模拟租约过期失败: %v", err)
	}
	third, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-work",
		"user-1",
		"conv-2",
		"run-2",
		time.Minute,
	)
	if err != nil {
		t.Fatalf("过期租约后的领取失败: %v", err)
	}
	if third == nil || third.AssetID != "asset-authorized" {
		t.Fatalf("过期租约应允许重新领取: %+v", third)
	}
	if err := db.ReleaseProjectAssetWork(
		ctx,
		"project-work",
		"user-1",
		"asset-authorized",
		"conv-2",
		third.LeaseOwner,
		AssetWorkNeedsFollowup,
		"需要补充证据",
	); err != nil {
		t.Fatalf("释放资产失败: %v", err)
	}
}

func TestManualProjectAssetIsAuthorizedOutsideScope(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-manual-auth.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-manual-auth",
		OwnerUserID: "user-1",
		Name:        "手工资产授权",
		Scope:       "allowed.example",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-manual-outside", ProjectID: "project-manual-auth", OwnerUserID: "user-1",
			Name: "用户明确资产", Kind: "domain", Value: "outside.example.net", Status: "active",
			Source: AssetSourceManual, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-agent-outside", ProjectID: "project-manual-auth", OwnerUserID: "user-1",
			Name: "自动发现资产", Kind: "domain", Value: "discovered.example.net", Status: "active",
			Source: AssetSourceAgent, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-manual-auth", "user-1"); err != nil {
		t.Fatalf("同步资产工作失败: %v", err)
	}
	manual, err := db.GetProjectAssetWork(ctx, "project-manual-auth", "user-1", "asset-manual-outside")
	if err != nil || manual == nil {
		t.Fatalf("读取手工资产工作项失败: %+v err=%v", manual, err)
	}
	if manual.AuthorizationState != AssetAuthorizationAuthorized ||
		manual.WorkState != AssetWorkBlocked ||
		manual.StateReason != assetHTTPProbeWaitReason {
		t.Fatalf("手工资产应直接授权并等待 HTTP 探测: %+v", manual)
	}
	agent, err := db.GetProjectAssetWork(ctx, "project-manual-auth", "user-1", "asset-agent-outside")
	if err != nil || agent == nil {
		t.Fatalf("读取自动发现资产工作项失败: %+v err=%v", agent, err)
	}
	if agent.AuthorizationState != AssetAuthorizationDiscovered ||
		agent.StateReason != "资产尚未获得项目测试授权" {
		t.Fatalf("自动发现资产不得自动授权: %+v", agent)
	}
}

func TestClaimHypothesisWithAssetLeaseIsAtomic(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-lease-claim.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-lease-claim", OwnerUserID: "user-1", Name: "租约领取",
		Scope: "lease.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-lease-claim", ProjectID: "project-lease-claim", OwnerUserID: "user-1",
		Name: "租约资产", Kind: "domain", Value: "lease.example.com", Status: "active",
		Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	markProjectAssetsHTTPReady(t, db, "project-lease-claim", "user-1")
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-lease-claim", OwnerUserID: "user-1", ProjectID: "project-lease-claim",
		Title: "租约领取", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-lease-claim", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	work, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-lease-claim",
		"user-1",
		"conv-lease-claim",
		"conv-lease-claim:run-1",
		time.Minute,
	)
	if err != nil || work == nil {
		t.Fatalf("领取资产失败: %+v err=%v", work, err)
	}
	item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-lease-claim", AssetID: work.AssetID,
		Dimension: "原子领取", Technique: "http", Status: "untested",
		Priority:             100,
		OriginConversationID: "conv-lease-claim", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建假设失败: %v", err)
	}
	secondItem, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-lease-claim", AssetID: work.AssetID,
		Dimension: "同资产第二条假设", Technique: "http", Status: "untested",
		Priority: 50, OriginConversationID: "conv-lease-claim", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建第二条假设失败: %v", err)
	}

	if _, err := db.ClaimNextProjectHypothesisForConversationAssetLease(
		ctx,
		"project-lease-claim",
		"user-1",
		"conv-lease-claim",
		"conv-lease-claim:stale-run",
		work.AssetID,
		time.Minute,
	); !errors.Is(err, ErrAssetLeaseLost) {
		t.Fatalf("旧 run 应被租约围栏拒绝: %v", err)
	}
	unchanged, err := db.GetProjectTestResultByID(ctx, "project-lease-claim", item.ID)
	if err != nil || unchanged == nil || unchanged.ExecutionState != ProjectExecutionOpen {
		t.Fatalf("租约失败不应提前领取假设: %+v err=%v", unchanged, err)
	}

	claimed, err := db.ClaimNextProjectHypothesisForConversationAssetLease(
		ctx,
		"project-lease-claim",
		"user-1",
		"conv-lease-claim",
		work.LeaseOwner,
		work.AssetID,
		time.Minute,
	)
	if err != nil || claimed == nil || claimed.ID != item.ID ||
		claimed.ExecutionState != ProjectExecutionRunning {
		t.Fatalf("有效租约未原子领取假设: %+v err=%v", claimed, err)
	}
	blocked, err := db.ClaimNextProjectHypothesisForConversationAssetLease(
		ctx,
		"project-lease-claim",
		"user-1",
		"conv-lease-claim",
		work.LeaseOwner,
		work.AssetID,
		time.Minute,
	)
	if err != nil || blocked != nil {
		t.Fatalf("同一 Web 资产不应并发领取第二条假设: item=%+v err=%v", blocked, err)
	}
	stillOpen, err := db.GetProjectTestResultByID(
		ctx,
		"project-lease-claim",
		secondItem.ID,
	)
	if err != nil || stillOpen == nil ||
		stillOpen.ExecutionState != ProjectExecutionOpen ||
		stillOpen.Status != "untested" {
		t.Fatalf("第二条假设应保持待领取: item=%+v err=%v", stillOpen, err)
	}
	testingWork, err := db.GetProjectAssetWork(
		ctx,
		"project-lease-claim",
		"user-1",
		work.AssetID,
	)
	if err != nil || testingWork == nil || testingWork.WorkState != AssetWorkTesting {
		t.Fatalf("领取后资产未标记 testing: %+v err=%v", testingWork, err)
	}
	if err := db.ReleaseProjectAssetWork(
		ctx,
		"project-lease-claim",
		"user-1",
		work.AssetID,
		"conv-lease-claim",
		"conv-lease-claim:stale-run",
		AssetWorkQueued,
		"旧运行不能释放新租约",
	); err == nil {
		t.Fatal("旧 run 不应释放当前资产租约")
	}
	privateWork, err := db.GetProjectAssetWork(
		ctx,
		"project-lease-claim",
		"user-1",
		work.AssetID,
	)
	if err != nil || privateWork == nil || privateWork.LeaseOwner != work.LeaseOwner {
		t.Fatalf("旧 run 释放失败后租约被破坏: %+v err=%v", privateWork, err)
	}
}

func TestClaimSpecifiedHypothesisWithAssetLease(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-lease-specified.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-specified-claim", OwnerUserID: "user-1", Name: "指定领取",
		Scope: "specified.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-specified-claim", ProjectID: "project-specified-claim", OwnerUserID: "user-1",
		Name: "指定资产", Kind: "domain", Value: "specified.example.com", Status: "active",
		Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	markProjectAssetsHTTPReady(t, db, "project-specified-claim", "user-1")
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-specified-claim", OwnerUserID: "user-1", ProjectID: "project-specified-claim",
		Title: "指定领取", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-specified-claim", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	work, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-specified-claim",
		"user-1",
		"conv-specified-claim",
		"conv-specified-claim:run-1",
		time.Minute,
	)
	if err != nil || work == nil {
		t.Fatalf("领取资产失败: %+v err=%v", work, err)
	}
	first, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID:        "hypothesis-specified-first",
		ProjectID: "project-specified-claim", AssetID: work.AssetID,
		Dimension: "高优先但非指定", Technique: "http", Status: "untested",
		Priority: 100, OriginConversationID: "conv-specified-claim",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建首个假设失败: %v", err)
	}
	second, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID:        "hypothesis-specified-second",
		ProjectID: "project-specified-claim", AssetID: work.AssetID,
		Dimension: "指定领取目标", Technique: "http", Status: "untested",
		Priority: 10, OriginConversationID: "conv-specified-claim",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建指定假设失败: %v", err)
	}
	claimed, err := db.ClaimProjectHypothesisForConversationAssetLease(
		ctx,
		"project-specified-claim",
		"user-1",
		"conv-specified-claim",
		work.LeaseOwner,
		work.AssetID,
		second.ID,
		time.Minute,
	)
	if err != nil || claimed == nil || claimed.ID != second.ID ||
		claimed.ExecutionState != ProjectExecutionRunning ||
		claimed.Attempts != 1 {
		t.Fatalf("未按指定 Hypothesis 原子领取: %+v err=%v", claimed, err)
	}
	firstAfter, err := db.GetProjectTestResultByID(
		ctx,
		"project-specified-claim",
		first.ID,
	)
	if err != nil || firstAfter == nil ||
		firstAfter.ExecutionState != ProjectExecutionOpen ||
		firstAfter.Status != "untested" {
		t.Fatalf("非指定 Hypothesis 不应被领取: %+v err=%v", firstAfter, err)
	}
	blocked, err := db.ClaimProjectHypothesisForConversationAssetLease(
		ctx,
		"project-specified-claim",
		"user-1",
		"conv-specified-claim",
		work.LeaseOwner,
		work.AssetID,
		first.ID,
		time.Minute,
	)
	if err != nil || blocked != nil {
		t.Fatalf("同资产已有运行任务时不应再领取: %+v err=%v", blocked, err)
	}
}

func TestConcurrentLeaseClaimDoesNotDuplicateHypothesis(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-lease-concurrent.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-lease-concurrent", OwnerUserID: "user-1", Name: "并发租约",
		Scope: "concurrent.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-lease-concurrent", ProjectID: "project-lease-concurrent", OwnerUserID: "user-1",
		Name: "并发资产", Kind: "domain", Value: "concurrent.example.com", Status: "active",
		Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	markProjectAssetsHTTPReady(t, db, "project-lease-concurrent", "user-1")
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-lease-concurrent", OwnerUserID: "user-1", ProjectID: "project-lease-concurrent",
		Title: "并发租约", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-lease-concurrent", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	work, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-lease-concurrent",
		"user-1",
		"conv-lease-concurrent",
		"conv-lease-concurrent:run-1",
		time.Minute,
	)
	if err != nil || work == nil {
		t.Fatalf("领取资产失败: %+v err=%v", work, err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-lease-concurrent", AssetID: work.AssetID,
		Dimension: "只能被领取一次", Technique: "http", Status: "untested",
		OriginConversationID: "conv-lease-concurrent", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建假设失败: %v", err)
	}

	var wg sync.WaitGroup
	results := make(chan *ProjectTestResult, 2)
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			item, claimErr := db.ClaimNextProjectHypothesisForConversationAssetLease(
				ctx,
				"project-lease-concurrent",
				"user-1",
				"conv-lease-concurrent",
				work.LeaseOwner,
				work.AssetID,
				time.Minute,
			)
			results <- item
			errs <- claimErr
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	claimedCount := 0
	for claimErr := range errs {
		if claimErr != nil {
			t.Fatalf("并发领取返回错误: %v", claimErr)
		}
	}
	for item := range results {
		if item != nil {
			claimedCount++
		}
	}
	if claimedCount != 1 {
		t.Fatalf("同一假设应只被领取一次，实际 %d", claimedCount)
	}
}

func TestReleaseProjectAssetWorkIsIdempotentAfterUserStop(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-release-idempotent.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-release-idempotent", OwnerUserID: "user-1", Name: "停止后释放",
		Scope: "release.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-release-idempotent", ProjectID: "project-release-idempotent", OwnerUserID: "user-1",
		Name: "释放资产", Kind: "domain", Value: "release.example.com", Status: "active",
		Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	markProjectAssetsHTTPReady(t, db, "project-release-idempotent", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-release-idempotent", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	work, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-release-idempotent",
		"user-1",
		"conv-release-idempotent",
		"conv-release-idempotent:run-1",
		time.Minute,
	)
	if err != nil || work == nil {
		t.Fatalf("领取资产失败: %+v err=%v", work, err)
	}
	if _, err := db.StopProjectAssetWork(
		ctx,
		"project-release-idempotent",
		"user-1",
		work.AssetID,
		"用户停止资产探测",
	); err != nil {
		t.Fatalf("停止资产失败: %v", err)
	}
	if err := db.ReleaseProjectAssetWork(
		ctx,
		"project-release-idempotent",
		"user-1",
		work.AssetID,
		"conv-release-idempotent",
		work.LeaseOwner,
		AssetWorkQueued,
		"编排清理已释放资产",
	); err != nil {
		t.Fatalf("用户停止后重复释放应幂等成功: %v", err)
	}
	current, err := db.GetProjectAssetWork(
		ctx,
		"project-release-idempotent",
		"user-1",
		work.AssetID,
	)
	if err != nil || current == nil || current.WorkState != AssetWorkBlocked ||
		current.StateReason != "用户停止资产探测" {
		t.Fatalf("幂等释放不应覆盖用户停止状态: %+v err=%v", current, err)
	}
}

func TestIntelImportRequiresProjectScope(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-intel-auth.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-intel-auth", OwnerUserID: "user-1", Name: "情报导入",
		Scope: "intel.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-fofa", ProjectID: "project-intel-auth", OwnerUserID: "user-1",
			Name: "情报资产", Kind: "url", Value: "https://intel.example.com",
			Status: "unknown", Source: AssetSourceFOFA, Criticality: "info",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-agent", ProjectID: "project-intel-auth", OwnerUserID: "user-1",
			Name: "自动发现资产", Kind: "url", Value: "https://agent.example.com",
			Status: "active", Source: AssetSourceAgent, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-intel-auth", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	fofa, err := db.GetProjectAssetWork(ctx, "project-intel-auth", "user-1", "asset-fofa")
	if err != nil || fofa == nil || fofa.AuthorizationState != AssetAuthorizationAuthorized {
		t.Fatalf("项目范围内的 FOFA 资产应被授权: %+v err=%v", fofa, err)
	}
	agent, err := db.GetProjectAssetWork(ctx, "project-intel-auth", "user-1", "asset-agent")
	if err != nil || agent == nil || agent.AuthorizationState != AssetAuthorizationDiscovered {
		t.Fatalf("Agent 自动发现资产不应自动授权: %+v err=%v", agent, err)
	}
}

func TestSwitchProjectAssetFocusRollsBackWhenTargetUnavailable(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-switch-rollback.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-switch-rollback", OwnerUserID: "user-1", Name: "切换回滚",
		Scope: "current.example.com\ntarget.example.com", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-current", ProjectID: "project-switch-rollback", OwnerUserID: "user-1",
			Name: "当前资产", Kind: "domain", Value: "current.example.com", Status: "active",
			Source: AssetSourceManual, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-target", ProjectID: "project-switch-rollback", OwnerUserID: "user-1",
			Name: "目标资产", Kind: "domain", Value: "target.example.com", Status: "active",
			Source: AssetSourceManual, Criticality: "low", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-switch-rollback", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-switch-rollback", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	current, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-switch-rollback",
		"user-1",
		"conv-switch-rollback",
		"run-switch-rollback",
		time.Minute,
	)
	if err != nil || current == nil || current.AssetID != "asset-current" {
		t.Fatalf("领取当前资产失败: work=%+v err=%v", current, err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET work_state = 'blocked'
		 WHERE project_id = ? AND asset_id = ?`,
		"project-switch-rollback",
		"asset-target",
	); err != nil {
		t.Fatalf("设置不可领取目标失败: %v", err)
	}
	running, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-switch-rollback", AssetID: "asset-current",
		Dimension: "运行中任务", Technique: "test", Status: "running",
		ExecutionState:       ProjectExecutionRunning,
		OriginConversationID: "conv-switch-rollback", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建运行中任务失败: %v", err)
	}
	if _, _, err := db.SwitchProjectAssetFocus(
		ctx,
		"project-switch-rollback",
		"user-1",
		"conv-switch-rollback",
		"run-switch-rollback",
		"asset-current",
		"asset-target",
		"用户切换优先资产",
		time.Minute,
	); err == nil {
		t.Fatal("目标不可领取时切换必须失败")
	}
	currentWork, err := db.GetProjectAssetWork(
		ctx,
		"project-switch-rollback",
		"user-1",
		"asset-current",
	)
	if err != nil || currentWork == nil || currentWork.WorkState != AssetWorkActive {
		t.Fatalf("切换失败后当前资产焦点被破坏: %+v err=%v", currentWork, err)
	}
	runningCurrent, err := db.GetProjectTestResultByID(
		ctx,
		"project-switch-rollback",
		running.ID,
	)
	if err != nil || runningCurrent == nil ||
		runningCurrent.ExecutionState != ProjectExecutionRunning {
		t.Fatalf("切换失败后运行中任务被破坏: %+v err=%v", runningCurrent, err)
	}
}

func TestProjectAssetWorkClaimPrefersFreshAndResetsFocus(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-budget.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-budget-order", OwnerUserID: "user-1", Name: "预算调度",
		Scope: "fresh.example.com\ndeferred.example.com", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-fresh", ProjectID: "project-budget-order", OwnerUserID: "user-1",
			Name: "待首测", Kind: "domain", Value: "fresh.example.com", Status: "active",
			Source: AssetSourceScope, Criticality: "low", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-deferred", ProjectID: "project-budget-order", OwnerUserID: "user-1",
			Name: "待跟进", Kind: "domain", Value: "deferred.example.com", Status: "active",
			Source: AssetSourceScope, Criticality: "critical", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-budget-order", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-budget-order", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = 'needs_followup', priority = 999, focus_started_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		now.Add(-2*time.Hour).Unix(),
		"project-budget-order",
		"asset-deferred",
	); err != nil {
		t.Fatalf("设置待跟进资产失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectAssetWork(
		ctx, "project-budget-order", "user-1", "conv-budget", "run-budget", time.Minute,
	)
	if err != nil {
		t.Fatalf("领取资产失败: %v", err)
	}
	if claimed == nil || claimed.AssetID != "asset-fresh" {
		t.Fatalf("待首测资产应优先于高分待跟进资产: %+v", claimed)
	}
	if claimed.FocusStartedAt.IsZero() || time.Since(claimed.FocusStartedAt) > time.Minute {
		t.Fatalf("首次领取应初始化资产焦点时间: %+v", claimed)
	}

	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET work_state = 'blocked'
		 WHERE project_id = ? AND asset_id = ?`,
		"project-budget-order",
		"asset-fresh",
	); err != nil {
		t.Fatalf("阻断已领取资产失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = 'needs_followup', lease_owner = '', lease_conversation_id = '',
		     lease_until = 0, priority = 1000, focus_started_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		now.Add(-2*time.Hour).Unix(),
		"project-budget-order",
		"asset-deferred",
	); err != nil {
		t.Fatalf("重置待跟进状态失败: %v", err)
	}
	claimed, err = db.ClaimNextProjectAssetWork(
		ctx, "project-budget-order", "user-1", "conv-budget", "run-budget-2", time.Minute,
	)
	if err != nil || claimed != nil {
		t.Fatalf("没有明确攻击路径的 needs_followup 不应自动领取: claimed=%+v err=%v", claimed, err)
	}
	withoutCandidate, err := db.GetProjectAssetWork(
		ctx,
		"project-budget-order",
		"user-1",
		"asset-deferred",
	)
	if err != nil || withoutCandidate == nil || withoutCandidate.WorkState != AssetWorkBlocked {
		t.Fatalf("无明确路径的待跟进资产应降级为 blocked: %+v err=%v", withoutCandidate, err)
	}
	var rejectedAudit int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM audit_logs
		 WHERE action = 'asset_work.auto_resume_rejected'
		   AND resource_id = ?`,
		"asset-deferred",
	).Scan(&rejectedAudit); err != nil || rejectedAudit < 1 {
		t.Fatalf("自动降级审计缺失: count=%d err=%v", rejectedAudit, err)
	}
	goal, err := db.UpsertProjectGraphNode(ctx, GraphNode{
		ID: "goal-auto-resume", ProjectID: "project-budget-order", Kind: "goal",
		Title: "取得目标权限", Status: "open", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建目标失败: %v", err)
	}
	intentNode, err := db.UpsertProjectGraphNode(ctx, GraphNode{
		ID: "intent-auto-resume", ProjectID: "project-budget-order", Kind: "intent",
		Title: "利用已确认入口", Status: "open", AssetID: "asset-deferred",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建意图失败: %v", err)
	}
	if err := db.CreateProjectGraphEdge(ctx, GraphEdge{
		ID: "edge-auto-resume", ProjectID: "project-budget-order",
		SrcID: goal.ID, DstID: intentNode.ID, Rel: "spawns", CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建目标关系失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID: "hypothesis-auto-resume", ProjectID: "project-budget-order", AssetID: "asset-deferred",
		Dimension: "利用已确认入口取得权限", Technique: "chain", Status: "untested",
		ExecutionState: "open", IntentID: intentNode.ID, Rationale: "已确认入口与鉴权缺口可直接串联",
		Expected: "取得目标权限证据", Priority: 95, Required: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建后续假设失败: %v", err)
	}
	if err := db.ReopenProjectAssetWork(
		ctx,
		"project-budget-order",
		"user-1",
		"asset-deferred",
		"用户重新打开明确攻击路径",
	); err != nil {
		t.Fatalf("重新打开资产失败: %v", err)
	}
	claimed, err = db.ClaimNextProjectAssetWork(
		ctx, "project-budget-order", "user-1", "conv-budget", "run-budget-3", time.Minute,
	)
	if err != nil || claimed == nil || claimed.AssetID != "asset-deferred" {
		t.Fatalf("明确攻击路径应允许自动领取: claimed=%+v err=%v", claimed, err)
	}
	if time.Since(claimed.FocusStartedAt) > time.Minute {
		t.Fatalf("重新领取待跟进资产应重置焦点预算: %+v", claimed)
	}
}

func TestSwitchProjectAssetFocusRejectsUnqualifiedNeedsFollowup(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-switch-needs-followup.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-switch-needs", OwnerUserID: "user-1", Name: "切换门禁",
		Scope: "current.example.com\ntarget.example.com", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-switch-current", ProjectID: "project-switch-needs", OwnerUserID: "user-1",
			Name: "当前", Kind: "domain", Value: "current.example.com", Status: "active",
			Source: AssetSourceManual, CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-switch-target", ProjectID: "project-switch-needs", OwnerUserID: "user-1",
			Name: "目标", Kind: "domain", Value: "target.example.com", Status: "active",
			Source: AssetSourceManual, CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-switch-needs", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-switch-needs", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	current, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-switch-needs",
		"user-1",
		"conv-switch-needs",
		"lease-switch-needs",
		time.Minute,
	)
	if err != nil || current == nil || current.AssetID != "asset-switch-current" {
		t.Fatalf("领取当前资产失败: %+v err=%v", current, err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = 'needs_followup', state_reason = '仅有 suspicious'
		 WHERE project_id = ? AND asset_id = ?`,
		"project-switch-needs",
		"asset-switch-target",
	); err != nil {
		t.Fatalf("设置待跟进资产失败: %v", err)
	}
	if _, _, err := db.SwitchProjectAssetFocus(
		ctx,
		"project-switch-needs",
		"user-1",
		"conv-switch-needs",
		"lease-switch-needs-2",
		"asset-switch-current",
		"asset-switch-target",
		"Planner 自动切换",
		time.Minute,
	); err == nil {
		t.Fatal("无强候选的 needs_followup 不应允许优先切换")
	}

	goal, err := db.UpsertProjectGraphNode(ctx, GraphNode{
		ID: "goal-switch-needs", ProjectID: "project-switch-needs", Kind: "goal",
		Title: "取得权限", Status: "open", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建目标失败: %v", err)
	}
	intentNode, err := db.UpsertProjectGraphNode(ctx, GraphNode{
		ID: "intent-switch-needs", ProjectID: "project-switch-needs", Kind: "intent",
		Title: "利用确认入口", Status: "open", AssetID: "asset-switch-target",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建意图失败: %v", err)
	}
	if err := db.CreateProjectGraphEdge(ctx, GraphEdge{
		ID: "edge-switch-needs", ProjectID: "project-switch-needs",
		SrcID: goal.ID, DstID: intentNode.ID, Rel: "spawns", CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建关系失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID: "hypothesis-switch-needs", ProjectID: "project-switch-needs",
		AssetID: "asset-switch-target", Dimension: "利用确认入口取得权限",
		Technique: "chain", Status: "untested", ExecutionState: "open",
		IntentID: intentNode.ID, Rationale: "已确认入口可直接串联",
		Expected: "取得权限证据", Priority: 95, Required: true,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建强候选失败: %v", err)
	}
	if err := db.ReopenProjectAssetWork(
		ctx,
		"project-switch-needs",
		"user-1",
		"asset-switch-target",
		"用户确认切换",
	); err != nil {
		t.Fatalf("重新打开目标资产失败: %v", err)
	}
	claimed, _, err := db.SwitchProjectAssetFocus(
		ctx,
		"project-switch-needs",
		"user-1",
		"conv-switch-needs",
		"lease-switch-needs-3",
		"asset-switch-current",
		"asset-switch-target",
		"用户确认优先切换",
		time.Minute,
	)
	if err != nil || claimed == nil || claimed.AssetID != "asset-switch-target" {
		t.Fatalf("存在强候选时应允许优先切换: %+v err=%v", claimed, err)
	}
}

func TestProjectAssetAutoResumeCandidateRejectsCrossAssetSource(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-auto-resume-cross.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-auto-resume-cross", OwnerUserID: "user-1", Name: "跨资产候选",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-cross-a", ProjectID: "project-auto-resume-cross", OwnerUserID: "user-1",
			Name: "A", Kind: "source", Value: "a", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-cross-b", ProjectID: "project-auto-resume-cross", OwnerUserID: "user-1",
			Name: "B", Kind: "source", Value: "b", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	fact, err := db.UpsertProjectGraphNode(ctx, GraphNode{
		ID: "fact-cross-b", ProjectID: "project-auto-resume-cross", Kind: "fact",
		Title: "B 的事实", Status: "confirmed", AssetID: "asset-cross-b",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建事实失败: %v", err)
	}
	intentNode, err := db.UpsertProjectGraphNode(ctx, GraphNode{
		ID: "intent-cross-a", ProjectID: "project-auto-resume-cross", Kind: "intent",
		Title: "A 的意图", Status: "open", AssetID: "asset-cross-a",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建意图失败: %v", err)
	}
	if err := db.CreateProjectGraphEdge(ctx, GraphEdge{
		ID: "edge-cross", ProjectID: "project-auto-resume-cross",
		SrcID: fact.ID, DstID: intentNode.ID, Rel: "derived_from", CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建跨资产关系失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID: "hypothesis-cross", ProjectID: "project-auto-resume-cross",
		AssetID: "asset-cross-a", Dimension: "跨资产错误候选", Technique: "chain",
		Status: "untested", ExecutionState: "open", IntentID: intentNode.ID,
		Rationale: "引用了其他资产事实", Expected: "不应自动唤醒", Priority: 95,
		Required: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建假设失败: %v", err)
	}
	if _, eligible, err := db.ProjectAssetAutoResumeCandidate(
		ctx,
		"project-auto-resume-cross",
		"asset-cross-a",
	); err != nil || eligible {
		t.Fatalf("跨资产来源不应成为强候选: eligible=%v err=%v", eligible, err)
	}
}

func TestHTTPProfileNegativeScoreLowersAssetPriority(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-http-score.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-score", OwnerUserID: "user-1", Name: "HTTP 评分",
		Scope: "example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-http-score", ProjectID: "project-http-score", OwnerUserID: "user-1",
		Name: "主站", Kind: "domain", Value: "example.com", Status: "active",
		Source: AssetSourceManual, Criticality: "high", RiskScore: 70,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-score", AssetID: "asset-http-score", OwnerUserID: "user-1",
		FinalURL: "https://example.com/not-found", StatusCode: 404,
		Title: "404 Not Found", BodyLength: 5, ProbeState: "triage_ready",
	}); err != nil {
		t.Fatalf("写入 HTTP Profile 失败: %v", err)
	}
	items, err := db.ListProjectAssetWork(ctx, "project-http-score", "user-1")
	if err != nil || len(items) != 1 {
		t.Fatalf("读取资产工作项失败: %+v err=%v", items, err)
	}
	if items[0].Priority != 110 {
		t.Fatalf("HTTP 负分未降低资产优先级: %+v", items[0])
	}
}

func TestProjectAssetWorkGroupMapsDuplicateAndStopsRepresentative(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-grouped-stop.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-grouped-stop",
		OwnerUserID: "user-1",
		Name:        "分组停止",
		Scope:       "example.com",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-group-https", ProjectID: "project-grouped-stop", OwnerUserID: "user-1",
			Name: "HTTPS 代表资产", Kind: "url", Value: "https://example.com", Status: "active",
			Source: AssetSourceManual, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-group-http", ProjectID: "project-grouped-stop", OwnerUserID: "user-1",
			Name: "HTTP 重复入口", Kind: "url", Value: "http://example.com", Status: "active",
			Source: AssetSourceManual, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	for _, assetID := range []string{"asset-group-https", "asset-group-http"} {
		if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
			ProjectID: "project-grouped-stop", AssetID: assetID, OwnerUserID: "user-1",
			InputURL: "https://example.com", FinalURL: "https://example.com",
			IP: "203.0.113.77", Port: 443, StatusCode: 200, Title: "same page",
			BodyLength: 128, BodyHash: "same-body", ProbeState: AssetHTTPProbeReady,
			ProbedAt: now, IPVerified: true,
		}); err != nil {
			t.Fatalf("写入 HTTP Profile 失败: %v", err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-grouped-stop", "user-1"); err != nil {
		t.Fatalf("同步资产工作项失败: %v", err)
	}
	work, err := db.ListProjectAssetWork(ctx, "project-grouped-stop", "user-1")
	if err != nil || len(work) != 1 || work[0].AssetID != "asset-group-https" {
		t.Fatalf("同一 Host 应保留一条代表工作项: %+v err=%v", work, err)
	}

	items, total, err := db.ListProjectAssetOverview(
		ctx,
		"project-grouped-stop",
		"user-1",
		AssetOverviewFilter{Limit: 20},
	)
	if err != nil || total != 2 {
		t.Fatalf("读取资产总览失败: total=%d err=%v", total, err)
	}
	stateByAsset := make(map[string]string, len(items))
	reasonByAsset := make(map[string]string, len(items))
	for _, item := range items {
		stateByAsset[item.ID] = item.WorkState
		reasonByAsset[item.ID] = item.StateReason
	}
	if stateByAsset["asset-group-https"] != AssetWorkQueued ||
		stateByAsset["asset-group-http"] != AssetWorkDerived {
		t.Fatalf("重复入口不应拥有独立调度状态: %+v", stateByAsset)
	}
	if !strings.Contains(reasonByAsset["asset-group-http"], "https://example.com") ||
		!strings.Contains(reasonByAsset["asset-group-http"], "代表状态：queued") {
		t.Fatalf("重复入口缺少代表资产说明: %+v", reasonByAsset)
	}

	result, err := db.StopProjectAssetWork(
		ctx,
		"project-grouped-stop",
		"user-1",
		"asset-group-http",
		"用户停止资产探测",
	)
	if err != nil || result == nil || result.AssetID != "asset-group-https" {
		t.Fatalf("重复入口停止应归并到代表资产: %+v err=%v", result, err)
	}
	representative, err := db.GetProjectAssetWork(
		ctx, "project-grouped-stop", "user-1", "asset-group-https",
	)
	if err != nil || representative == nil || representative.WorkState != AssetWorkBlocked {
		t.Fatalf("代表资产未停止: %+v err=%v", representative, err)
	}
	items, _, err = db.ListProjectAssetOverview(
		ctx,
		"project-grouped-stop",
		"user-1",
		AssetOverviewFilter{Limit: 20},
	)
	if err != nil {
		t.Fatalf("停止后读取资产总览失败: %v", err)
	}
	for _, item := range items {
		want := AssetWorkBlocked
		if item.ID == "asset-group-http" {
			want = AssetWorkDerived
		}
		if item.WorkState != want {
			t.Fatalf("停止后组状态错误: item=%+v want=%s", item, want)
		}
	}
}

func TestProjectAssetWorkCanSkipDeferredAsset(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-skip.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-work-skip", OwnerUserID: "user-1", Name: "资产跳过",
		Scope: "first.example.com\nsecond.example.com", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-first", ProjectID: "project-work-skip", OwnerUserID: "user-1",
			Name: "首个资产", Kind: "domain", Value: "first.example.com", Status: "active",
			Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-second", ProjectID: "project-work-skip", OwnerUserID: "user-1",
			Name: "第二个资产", Kind: "domain", Value: "second.example.com", Status: "active",
			Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-work-skip", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-work-skip", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectAssetWorkExcluding(
		ctx,
		"project-work-skip",
		"user-1",
		"conv-skip",
		"run-skip",
		time.Minute,
		[]string{"asset-first"},
	)
	if err != nil {
		t.Fatalf("跳过资产后领取失败: %v", err)
	}
	if claimed == nil || claimed.AssetID != "asset-second" {
		t.Fatalf("应跳过已延迟资产并领取下一项: %+v", claimed)
	}
}

func TestProjectAssetWorkConversationWindowClaimIsAtomic(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-window.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-work-window", OwnerUserID: "user-1", Name: "资产窗口",
		Scope:  "first.window.example\nsecond.window.example\nthird.window.example",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-window-db-first", ProjectID: "project-work-window", OwnerUserID: "user-1",
			Name: "第一资产", Kind: "domain", Value: "first.window.example", Status: "active",
			Source: AssetSourceScope, Criticality: "critical", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-window-db-second", ProjectID: "project-work-window", OwnerUserID: "user-1",
			Name: "第二资产", Kind: "domain", Value: "second.window.example", Status: "active",
			Source: AssetSourceScope, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-window-db-third", ProjectID: "project-work-window", OwnerUserID: "user-1",
			Name: "第三资产", Kind: "domain", Value: "third.window.example", Status: "active",
			Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-work-window", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-work-window", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	first, err := db.ClaimNextProjectAssetWorkForConversationWindow(
		ctx,
		"project-work-window",
		"user-1",
		"conv-window",
		"conv-window:run-1",
		time.Minute,
		2,
		nil,
	)
	if err != nil || first == nil {
		t.Fatalf("领取窗口首个资产失败: %+v err=%v", first, err)
	}

	const contenders = 8
	results := make(chan *ProjectAssetWork, contenders)
	errs := make(chan error, contenders)
	var wg sync.WaitGroup
	for index := 0; index < contenders; index++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			item, claimErr := db.ClaimNextProjectAssetWorkForConversationWindow(
				ctx,
				"project-work-window",
				"user-1",
				"conv-window",
				fmt.Sprintf("conv-window:run-%d", index+2),
				time.Minute,
				2,
				nil,
			)
			results <- item
			errs <- claimErr
		}(index)
	}
	wg.Wait()
	close(results)
	close(errs)
	claimed := 0
	for claimErr := range errs {
		if claimErr != nil {
			t.Fatalf("并发窗口领取返回错误: %v", claimErr)
		}
	}
	for item := range results {
		if item != nil {
			claimed++
		}
	}
	if claimed != 1 {
		t.Fatalf("窗口为 2 时，已有 1 个租约后只应再领取 1 个，实际 %d", claimed)
	}
	active, err := db.ListActiveProjectAssetWorksForConversation(
		ctx,
		"project-work-window",
		"user-1",
		"conv-window",
	)
	if err != nil || len(active) != 2 {
		t.Fatalf("并发领取后活跃窗口错误: %+v err=%v", active, err)
	}
}

func TestAssetWorkWindowPrefersAssetWithOpenHypothesis(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-open-priority.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-work-open-priority", OwnerUserID: "user-1", Name: "待办优先",
		Scope: "idle.window.example\nready.window.example", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-work-open-priority", OwnerUserID: "user-1",
		ProjectID: "project-work-open-priority", Title: "待办优先",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-window-idle", ProjectID: "project-work-open-priority", OwnerUserID: "user-1",
			Name: "空闲高优资产", Kind: "domain", Value: "idle.window.example", Status: "active",
			Source: AssetSourceScope, Criticality: "critical", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-window-ready", ProjectID: "project-work-open-priority", OwnerUserID: "user-1",
			Name: "已有待办资产", Kind: "domain", Value: "ready.window.example", Status: "active",
			Source: AssetSourceScope, Criticality: "low", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-work-open-priority", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-work-open-priority", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-work-open-priority", AssetID: "asset-window-ready",
		Dimension: "已有明确待办", Technique: "http", Status: "untested",
		Priority: 1, OriginConversationID: "conv-work-open-priority",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建待办 Hypothesis 失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectAssetWorkForConversationWindow(
		ctx,
		"project-work-open-priority",
		"user-1",
		"conv-work-open-priority",
		"conv-work-open-priority:run-1",
		time.Minute,
		3,
		nil,
	)
	if err != nil || claimed == nil {
		t.Fatalf("领取资产失败: %+v err=%v", claimed, err)
	}
	if claimed.AssetID != "asset-window-ready" {
		t.Fatalf("应优先领取已有待办 Hypothesis 的资产: %+v", claimed)
	}
}

func TestAssetWorkWindowPrefersHTTPReadyAsset(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-http-ready.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-work-http-ready", OwnerUserID: "user-1", Name: "HTTP Ready 优先",
		Scope: "idle.ready.example\nhttp.ready.example", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-http-idle", ProjectID: "project-work-http-ready", OwnerUserID: "user-1",
			Name: "未探测高优资产", Kind: "url", Value: "https://idle.ready.example",
			Status: "active", Source: AssetSourceScope, Criticality: "critical",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-http-ready", ProjectID: "project-work-http-ready", OwnerUserID: "user-1",
			Name: "已探测资产", Kind: "url", Value: "https://http.ready.example",
			Status: "active", Source: AssetSourceScope, Criticality: "low",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-work-http-ready", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID:   "project-work-http-ready",
		AssetID:     "asset-http-ready",
		OwnerUserID: "user-1",
		InputURL:    "https://http.ready.example",
		FinalURL:    "https://http.ready.example",
		StatusCode:  200,
		Title:       "ready",
		BodyLength:  100,
		ProbeState:  AssetHTTPProbeReady,
		ProbedAt:    now,
	}); err != nil {
		t.Fatalf("写入 HTTP Profile 失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectAssetWorkForConversationWindow(
		ctx,
		"project-work-http-ready",
		"user-1",
		"conv-http-ready",
		"conv-http-ready:run-1",
		time.Minute,
		3,
		nil,
	)
	if err != nil || claimed == nil {
		t.Fatalf("领取资产失败: %+v err=%v", claimed, err)
	}
	if claimed.AssetID != "asset-http-ready" {
		t.Fatalf("已有 triage_ready profile 的资产应优先领取: %+v", claimed)
	}
}

func TestReleaseProjectAssetWorksForConversationOnlyReleasesOwningRun(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-work-window-release.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-window-release", OwnerUserID: "user-1", Name: "窗口释放",
		Scope:  "first.release.example\nsecond.release.example\nother.release.example",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-release-first", ProjectID: "project-window-release", OwnerUserID: "user-1",
			Name: "第一资产", Kind: "domain", Value: "first.release.example", Status: "active",
			Source: AssetSourceScope, Criticality: "critical", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-release-second", ProjectID: "project-window-release", OwnerUserID: "user-1",
			Name: "第二资产", Kind: "domain", Value: "second.release.example", Status: "active",
			Source: AssetSourceScope, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-release-other", ProjectID: "project-window-release", OwnerUserID: "user-1",
			Name: "其他会话资产", Kind: "domain", Value: "other.release.example", Status: "active",
			Source: AssetSourceScope, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	markProjectAssetsHTTPReady(t, db, "project-window-release", "user-1")
	if err := db.SyncProjectAssetWork(ctx, "project-window-release", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	claimedWorks := make([]ProjectAssetWork, 0, 2)
	for range 2 {
		claimed, err := db.ClaimNextProjectAssetWorkForConversationWindow(
			ctx,
			"project-window-release",
			"user-1",
			"conv-release",
			"conv-release:run-1",
			time.Minute,
			2,
			nil,
		)
		if err != nil || claimed == nil {
			t.Fatalf("领取会话资产失败: %+v err=%v", claimed, err)
		}
		claimedWorks = append(claimedWorks, *claimed)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET lease_owner = ? WHERE project_id = ? AND asset_id = ?`,
		"conv-release:run-2",
		"project-window-release",
		claimedWorks[0].AssetID,
	); err != nil {
		t.Fatalf("模拟下一 run 接管租约失败: %v", err)
	}
	other, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-window-release",
		"user-1",
		"conv-other",
		"conv-other:run-1",
		time.Minute,
	)
	if err != nil || other == nil {
		t.Fatalf("领取其他会话资产失败: %+v err=%v", other, err)
	}
	released, err := db.ReleaseProjectAssetWorksForConversation(
		ctx,
		"project-window-release",
		"user-1",
		"conv-release",
		"conv-release:run-1",
		AssetWorkQueued,
		"编排结束释放会话资产",
	)
	if err != nil || released != 1 {
		t.Fatalf("释放会话资产数量错误: released=%d err=%v", released, err)
	}
	releasedWorks, err := db.ListActiveProjectAssetWorksForConversation(
		ctx,
		"project-window-release",
		"user-1",
		"conv-release",
	)
	if err != nil || len(releasedWorks) != 1 || releasedWorks[0].LeaseOwner != "conv-release:run-2" {
		t.Fatalf("下一 run 租约被错误释放: %+v err=%v", releasedWorks, err)
	}
	otherWork, err := db.GetProjectAssetWork(
		ctx,
		"project-window-release",
		"user-1",
		other.AssetID,
	)
	if err != nil || otherWork == nil || otherWork.LeaseConversationID != "conv-other" {
		t.Fatalf("其他会话租约不应被释放: %+v err=%v", otherWork, err)
	}
}

func TestAssetCloseoutRequiresCoveredTests(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-closeout.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-closeout",
		OwnerUserID: "user-1",
		Name:        "关闭门禁",
		Scope:       "example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-closeout", ProjectID: "project-closeout", OwnerUserID: "user-1",
		Name: "主站", Kind: "url", Value: "https://example.com", Status: "active",
		Source: AssetSourceManual, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-closeout",
		AssetID:   "asset-closeout",
		Dimension: "登录鉴权",
		Technique: "未登录访问",
		Status:    "untested",
		Priority:  80,
		Required:  true,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建测试失败: %v", err)
	}
	status, err := db.AssetCloseoutStatus(ctx, "project-closeout", "user-1", "asset-closeout")
	if err != nil {
		t.Fatalf("读取关闭门禁失败: %v", err)
	}
	if status.CanClose {
		t.Fatalf("未完成测试不应允许关闭: %+v", status)
	}
	items, err := db.ListProjectTestResultsByAsset(ctx, "project-closeout", "asset-closeout", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("读取测试失败: %+v err=%v", items, err)
	}
	items[0].Status = "tested_clean"
	items[0].ExecutionState = ProjectExecutionDone
	items[0].OutcomeState = ProjectOutcomeClean
	items[0].Evidence = "未登录请求返回 403"
	items[0].UpdatedAt = time.Now().UTC()
	if _, err := db.UpsertProjectTestResult(ctx, items[0]); err != nil {
		t.Fatalf("更新测试失败: %v", err)
	}
	status, err = db.AssetCloseoutStatus(ctx, "project-closeout", "user-1", "asset-closeout")
	if err != nil {
		t.Fatalf("重新读取关闭门禁失败: %v", err)
	}
	if !status.CanClose {
		t.Fatalf("覆盖完成的资产应允许关闭: %+v", status)
	}
}

func TestAssetCloseoutUsesAggregateEvidenceBeyondListLimit(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-closeout-aggregate.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-closeout-aggregate", OwnerUserID: "user-1", Name: "聚合门禁",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-closeout-aggregate", ProjectID: "project-closeout-aggregate",
		OwnerUserID: "user-1", Name: "聚合资产", Kind: "url",
		Value: "https://aggregate.example.com", Status: "active",
		Source: AssetSourceManual, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-closeout-aggregate", AssetID: "asset-closeout-aggregate",
		Dimension: "登录鉴权", Technique: "未登录访问", Status: "tested_clean",
		Required: true, Evidence: "匿名请求返回 403", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建测试结果失败: %v", err)
	}
	for index := 0; index < 500; index++ {
		if err := db.CreateVulnerability(ctx, Vulnerability{
			ID:        fmt.Sprintf("aggregate-finding-%03d", index),
			ProjectID: "project-closeout-aggregate", AssetID: "asset-closeout-aggregate",
			OwnerUserID: "user-1", Title: "有证据漏洞", Severity: "medium",
			Status: "confirmed", Target: "https://aggregate.example.com/item?id=1",
			Evidence:  "参数化请求返回固定响应，注入表达式未改变结果",
			CreatedAt: now, UpdatedAt: now.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("创建第 %d 个漏洞失败: %v", index, err)
		}
	}
	if err := db.CreateVulnerability(ctx, Vulnerability{
		ID: "aggregate-missing-evidence", ProjectID: "project-closeout-aggregate",
		AssetID: "asset-closeout-aggregate", OwnerUserID: "user-1",
		Title: "缺少证据漏洞", Severity: "medium", Status: "confirmed",
		Target:    "https://aggregate.example.com/item?id=2",
		CreatedAt: now, UpdatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("创建缺证据漏洞失败: %v", err)
	}
	status, err := db.AssetCloseoutStatus(
		ctx,
		"project-closeout-aggregate",
		"user-1",
		"asset-closeout-aggregate",
	)
	if err != nil {
		t.Fatalf("读取关闭门禁失败: %v", err)
	}
	if status.CanClose || status.EvidenceGaps == 0 {
		t.Fatalf("超过列表上限的缺证据漏洞仍应阻断关闭: %+v", status)
	}
}

func TestStopProjectAssetWorkClosesUnfinishedIntentsAndTests(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-user-stop.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-user-stop", OwnerUserID: "user-1", Name: "用户停止资产",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-user-stop", ProjectID: "project-user-stop", OwnerUserID: "user-1",
		Name: "停止目标", Kind: "url", Value: "https://stop.example.com",
		Status: "active", Source: AssetSourceManual, Criticality: "high",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	markProjectAssetsHTTPReady(t, db, "project-user-stop", "user-1")
	for _, node := range []GraphNode{
		{ID: "intent-stop-open", ProjectID: "project-user-stop", Kind: "intent", Title: "待办", Status: "open", AssetID: "asset-user-stop", CreatedAt: now, UpdatedAt: now},
		{ID: "intent-stop-running", ProjectID: "project-user-stop", Kind: "intent", Title: "运行中", Status: "running", AssetID: "asset-user-stop", CreatedAt: now, UpdatedAt: now},
		{ID: "intent-stop-done", ProjectID: "project-user-stop", Kind: "intent", Title: "已完成", Status: "done", AssetID: "asset-user-stop", CreatedAt: now, UpdatedAt: now},
	} {
		if err := db.CreateProjectGraphNode(ctx, node); err != nil {
			t.Fatalf("创建意图失败: %v", err)
		}
	}
	for _, item := range []ProjectTestResult{
		{ID: "test-stop-untested", ProjectID: "project-user-stop", AssetID: "asset-user-stop", Dimension: "待办测试", Technique: "http", Status: "untested", IntentID: "intent-stop-open", CreatedAt: now, UpdatedAt: now},
		{ID: "test-stop-running", ProjectID: "project-user-stop", AssetID: "asset-user-stop", Dimension: "运行测试", Technique: "http", Status: "running", IntentID: "intent-stop-running", CreatedAt: now, UpdatedAt: now},
		{ID: "test-stop-clean", ProjectID: "project-user-stop", AssetID: "asset-user-stop", Dimension: "已完成测试", Technique: "http", Status: "tested_clean", Evidence: "HTTP 200", IntentID: "intent-stop-done", CreatedAt: now, UpdatedAt: now},
	} {
		if _, err := db.UpsertProjectTestResult(ctx, item); err != nil {
			t.Fatalf("创建测试结果失败: %v", err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-user-stop", "user-1"); err != nil {
		t.Fatalf("同步资产工作项失败: %v", err)
	}
	result, err := db.StopProjectAssetWork(
		ctx,
		"project-user-stop",
		"user-1",
		"asset-user-stop",
		"用户停止资产探测",
	)
	if err != nil {
		t.Fatalf("停止资产失败: %v", err)
	}
	if result.StoppedIntents != 2 || result.StoppedTests != 2 {
		t.Fatalf("停止数量错误: %+v", result)
	}
	work, err := db.GetProjectAssetWork(ctx, "project-user-stop", "user-1", "asset-user-stop")
	if err != nil || work == nil || work.WorkState != AssetWorkBlocked ||
		!strings.Contains(work.StateReason, "用户停止资产探测") {
		t.Fatalf("资产工作项未停止: %+v err=%v", work, err)
	}
	for _, intentID := range []string{"intent-stop-open", "intent-stop-running"} {
		node, err := db.GetProjectGraphNode(ctx, intentID, "project-user-stop")
		if err != nil || node.Status != "stopped" || !strings.Contains(node.Detail, "用户停止资产探测") {
			t.Fatalf("意图未停止: %+v err=%v", node, err)
		}
	}
	done, err := db.GetProjectGraphNode(ctx, "intent-stop-done", "project-user-stop")
	if err != nil || done.Status != "done" {
		t.Fatalf("已完成意图不应被改写: %+v err=%v", done, err)
	}
	for _, testID := range []string{"test-stop-untested", "test-stop-running"} {
		item, err := db.GetProjectTestResultByID(ctx, "project-user-stop", testID)
		if err != nil || item.Status != "stopped" || item.StateReason != AssetUserStopReason {
			t.Fatalf("测试结果未停止: %+v err=%v", item, err)
		}
	}
	clean, err := db.GetProjectTestResultByID(ctx, "project-user-stop", "test-stop-clean")
	if err != nil || clean.Status != "tested_clean" {
		t.Fatalf("已完成测试不应被改写: %+v err=%v", clean, err)
	}
	if _, err := db.StopProjectAssetWork(
		ctx,
		"project-user-stop",
		"user-1",
		"asset-user-stop",
		"重复停止",
	); !errors.Is(err, ErrAssetWorkNotStoppable) {
		t.Fatalf("已停止资产不应重复停止: %v", err)
	}
}

func TestReleaseBlockedAssetClosesOpenHypotheses(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-release-closeout.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-release-closeout", OwnerUserID: "user-1", Name: "资产关闭级联",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-release-closeout", ProjectID: "project-release-closeout",
		OwnerUserID: "user-1", Name: "release-closeout.example",
		Kind: "url", Value: "https://release-closeout.example",
		Status: "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	markProjectAssetsHTTPReady(t, db, "project-release-closeout", "user-1")
	if err := db.CreateProjectGraphNode(ctx, GraphNode{
		ID: "intent-release-closeout", ProjectID: "project-release-closeout",
		Kind: "intent", Title: "待处理意图", Status: "open",
		AssetID: "asset-release-closeout", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID: "test-release-closeout", ProjectID: "project-release-closeout",
		AssetID: "asset-release-closeout", Dimension: "待处理意图", Technique: "http",
		Status: "untested", ExecutionState: ProjectExecutionOpen,
		IntentID: "intent-release-closeout", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SyncProjectAssetWork(ctx, "project-release-closeout", "user-1"); err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-release-closeout",
		"user-1",
		"conv-release-closeout",
		"lease-release-closeout",
		time.Minute,
	)
	if err != nil || claimed == nil {
		t.Fatalf("领取资产失败: %+v err=%v", claimed, err)
	}
	if err := db.ReleaseProjectAssetWork(
		ctx,
		"project-release-closeout",
		"user-1",
		"asset-release-closeout",
		"conv-release-closeout",
		"lease-release-closeout",
		AssetWorkBlocked,
		"尚未建立可验证的测试计划",
	); err != nil {
		t.Fatal(err)
	}
	item, err := db.GetProjectTestResultByID(
		ctx,
		"project-release-closeout",
		"test-release-closeout",
	)
	if err != nil || item.Status != "blocked" ||
		!strings.Contains(item.StateReason, "asset_closed") {
		t.Fatalf("资产关闭后待处理 Hypothesis 未收敛: %+v err=%v", item, err)
	}
	node, err := db.GetProjectGraphNode(
		ctx,
		"intent-release-closeout",
		"project-release-closeout",
	)
	if err != nil || node.Status != "blocked" ||
		!strings.Contains(node.Detail, "asset_closed") {
		t.Fatalf("资产关闭后 Intent 节点未收敛: %+v err=%v", node, err)
	}
}
