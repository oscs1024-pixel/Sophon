package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
)

const (
	AssetAuthorizationDiscovered = "discovered"
	AssetAuthorizationAuthorized = "authorized"
	AssetAuthorizationOutOfScope = "out_of_scope"

	AssetWorkQueued        = "queued"
	AssetWorkActive        = "active"
	AssetWorkTesting       = "testing"
	AssetWorkNeedsFollowup = "needs_followup"
	AssetWorkBlocked       = "blocked"
	AssetWorkAwaitingUser  = "awaiting_user"
	AssetWorkComplete      = "complete"
	AssetWorkReopened      = "reopened"
	AssetWorkDerived       = "derived"

	AssetUserStopReason      = "user_asset_stopped"
	assetHTTPProbeWaitReason = "等待 HTTP 探测完成"
)

var (
	ErrAssetWorkNotStoppable = errors.New("资产当前状态不允许停止")
	ErrAssetLeaseLost        = errors.New("资产租约已失效或不属于当前会话")
)

func IsDatabaseBusyError(err error) bool {
	if err == nil {
		return false
	}
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) {
		return sqliteErr.Code == sqlite3.ErrBusy || sqliteErr.Code == sqlite3.ErrLocked
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database is locked") ||
		strings.Contains(message, "database table is locked")
}

var assetAuthorizationStates = map[string]bool{
	AssetAuthorizationDiscovered: true,
	AssetAuthorizationAuthorized: true,
	AssetAuthorizationOutOfScope: true,
}

var assetWorkStates = map[string]bool{
	AssetWorkQueued:        true,
	AssetWorkActive:        true,
	AssetWorkTesting:       true,
	AssetWorkNeedsFollowup: true,
	AssetWorkBlocked:       true,
	AssetWorkAwaitingUser:  true,
	AssetWorkComplete:      true,
	AssetWorkReopened:      true,
}

type ProjectAssetWork struct {
	ProjectID           string    `json:"projectId"`
	OwnerUserID         string    `json:"ownerUserId"`
	AssetID             string    `json:"assetId"`
	AssetName           string    `json:"assetName"`
	AssetKind           string    `json:"assetKind"`
	AssetValue          string    `json:"assetValue"`
	QualityStatus       string    `json:"qualityStatus"`
	AssetStatus         string    `json:"assetStatus"`
	Criticality         string    `json:"criticality"`
	RiskScore           int       `json:"riskScore"`
	AuthorizationState  string    `json:"authorizationState"`
	WorkState           string    `json:"workState"`
	Priority            int       `json:"priority"`
	StateReason         string    `json:"stateReason"`
	LeaseOwner          string    `json:"leaseOwner"`
	LeaseConversationID string    `json:"leaseConversationId"`
	LeaseUntil          time.Time `json:"leaseUntil"`
	LastProgressAt      time.Time `json:"lastProgressAt"`
	FocusStartedAt      time.Time `json:"focusStartedAt"`
	CloseoutReason      string    `json:"closeoutReason"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

type ProjectAssetStopResult struct {
	AssetID        string `json:"assetId"`
	StoppedIntents int64  `json:"stoppedIntents"`
	StoppedTests   int64  `json:"stoppedTests"`
}

func NormalizeAssetWorkState(value string) (string, bool) {
	state := strings.ToLower(strings.TrimSpace(value))
	if state == "" {
		state = AssetWorkQueued
	}
	return state, assetWorkStates[state]
}

// SyncProjectAssetWork projects current assets into the persisted work queue.
// Coverage and test results remain the source of truth; this table only stores
// scheduling, authorization and closeout state.
func (db *DB) SyncProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) error {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	if projectID == "" || ownerUserID == "" {
		return fmt.Errorf("项目或用户不能为空")
	}
	project, err := db.GetProject(ctx, projectID, ownerUserID)
	if err != nil {
		return err
	}
	assets, err := db.ListProjectAssets(ctx, projectID, ownerUserID)
	if err != nil {
		return err
	}
	existing, err := db.listProjectAssetWorkRows(ctx, projectID, ownerUserID)
	if err != nil {
		return err
	}
	profiles, err := db.listProjectHTTPProfileMap(ctx, projectID)
	if err != nil {
		return err
	}
	groups := buildProjectAssetWorkGroups(assets, profiles)
	now := time.Now().UTC()
	for _, group := range groups {
		representative := group.Representative
		profile := profiles[representative.ID]
		duplicateOf := strings.TrimSpace(profile.DuplicateOfAsset)
		if duplicateOf == "" || !projectAssetWorkGroupContains(group, duplicateOf) {
			continue
		}
		profile.DuplicateOfAsset = ""
		profile.PriorityScore, profile.PriorityReason = scoreAssetHTTPProfile(profile)
		profiles[representative.ID] = profile
		if _, err := db.ExecContext(
			ctx,
			`UPDATE asset_http_profiles
			 SET duplicate_of_asset_id = '', priority_score = ?, priority_reason = ?, updated_at = ?
			 WHERE project_id = ? AND asset_id = ? AND duplicate_of_asset_id = ?`,
			profile.PriorityScore,
			profile.PriorityReason,
			now.Unix(),
			projectID,
			representative.ID,
			duplicateOf,
		); err != nil {
			return err
		}
	}
	for _, group := range groups {
		asset := group.Representative
		current, ok := existing[asset.ID]
		authorization := assetAuthorizationState(project.Scope, asset)
		state := AssetWorkQueued
		reason := ""
		switch {
		case !isActionableAssetKind(asset.Kind):
			state = AssetWorkBlocked
			reason = "历史资产类型不再进入工作队列"
		case asset.Status != "" && !strings.EqualFold(asset.Status, "active"):
			state = AssetWorkBlocked
			reason = "资产未启用"
		case asset.QualityStatus == AssetQualityDuplicate ||
			asset.QualityStatus == AssetQualityCrossTypeDuplicate ||
			asset.QualityStatus == AssetQualityInvalid ||
			asset.QualityStatus == AssetQualityLegacyUnsupported:
			state = AssetWorkAwaitingUser
			reason = "资产质量需要人工确认: " + asset.QualityStatus
		case asset.QualityStatus == AssetQualitySuspicious:
			state = AssetWorkAwaitingUser
			reason = "资产质量可疑，需要确认后测试"
		case authorization != AssetAuthorizationAuthorized:
			state = AssetWorkBlocked
			reason = "资产尚未获得项目测试授权"
		case profiles[asset.ID].DuplicateOfAsset != "":
			state = AssetWorkDerived
			reason = fmt.Sprintf(
				"HTTP 页面重复，由代表资产 %s 执行测试",
				profiles[asset.ID].DuplicateOfAsset,
			)
		case assetRequiresHTTPProbe(asset.Kind) &&
			!assetHTTPProfileReady(profiles[asset.ID]):
			state = AssetWorkBlocked
			reason = assetHTTPProbeBlockedReason(profiles[asset.ID])
		}
		priority := group.Priority
		if ok && isActiveAssetWork(current) && current.Priority > priority {
			priority = current.Priority
		}
		if !ok {
			_, err = db.ExecContext(
				ctx,
				`INSERT INTO project_asset_work (
					project_id, owner_user_id, asset_id, authorization_state, work_state,
					priority, state_reason, lease_owner, lease_conversation_id, lease_until,
					last_progress_at, closeout_reason, created_at, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, '', '', 0, 0, '', ?, ?)`,
				projectID,
				ownerUserID,
				asset.ID,
				authorization,
				state,
				priority,
				reason,
				now.Unix(),
				now.Unix(),
			)
			if err != nil {
				return err
			}
			continue
		}

		nextState := current.WorkState
		nextReason := current.StateReason
		clearLease := false
		autoResumeRejected := false
		if isActiveAssetWork(current) && !current.LeaseUntil.IsZero() && !current.LeaseUntil.After(now) {
			nextState = AssetWorkQueued
			nextReason = "资产租约已过期，重新排队"
			clearLease = true
		} else if authorization != AssetAuthorizationAuthorized && !isActiveAssetWork(current) {
			nextState = AssetWorkBlocked
			nextReason = "资产尚未获得项目测试授权"
		} else if state != AssetWorkQueued && !isActiveAssetWork(current) && current.WorkState != AssetWorkComplete {
			nextState = state
			nextReason = reason
		} else if state != AssetWorkQueued && isActiveAssetWork(current) {
			nextState = state
			nextReason = reason
			clearLease = true
		} else if state == AssetWorkQueued &&
			(current.WorkState == AssetWorkQueued || current.WorkState == AssetWorkReopened) {
			nextState = current.WorkState
			nextReason = current.StateReason
		} else if state == AssetWorkQueued &&
			current.WorkState == AssetWorkBlocked &&
			current.StateReason == assetHTTPProbeWaitReason {
			nextState = AssetWorkQueued
			nextReason = ""
		} else if state == AssetWorkQueued &&
			current.WorkState == AssetWorkDerived {
			nextState = AssetWorkQueued
			nextReason = ""
		}
		if authorization != AssetAuthorizationAuthorized && isActiveAssetWork(current) {
			nextState = AssetWorkBlocked
			nextReason = "资产授权已失效，停止继续测试"
			clearLease = true
		}
		if current.WorkState == AssetWorkNeedsFollowup &&
			nextState != AssetWorkBlocked {
			_, autoResume, resumeErr := db.ProjectAssetAutoResumeCandidate(
				ctx,
				projectID,
				asset.ID,
			)
			if resumeErr != nil {
				return resumeErr
			}
			if !autoResume {
				nextState = AssetWorkBlocked
				nextReason = strings.TrimSpace(
					current.StateReason + "；无明确攻击路径，停止自动唤醒",
				)
				autoResumeRejected = true
			}
		}
		if !clearLease &&
			current.AuthorizationState == authorization &&
			current.WorkState == nextState &&
			current.Priority == priority &&
			current.StateReason == nextReason {
			continue
		}
		if clearLease {
			_, err = db.ExecContext(
				ctx,
				`UPDATE project_asset_work
				 SET authorization_state = ?, work_state = ?, priority = ?, state_reason = ?,
				     lease_owner = '', lease_conversation_id = '', lease_until = 0, updated_at = ?
				 WHERE project_id = ? AND asset_id = ?`,
				authorization,
				nextState,
				priority,
				nextReason,
				now.Unix(),
				projectID,
				asset.ID,
			)
		} else {
			_, err = db.ExecContext(
				ctx,
				`UPDATE project_asset_work
				 SET authorization_state = ?, work_state = ?, priority = ?, state_reason = ?, updated_at = ?
				 WHERE project_id = ? AND asset_id = ?`,
				authorization,
				nextState,
				priority,
				nextReason,
				now.Unix(),
				projectID,
				asset.ID,
			)
		}
		if err != nil {
			return err
		}
		if autoResumeRejected {
			if err := db.AddAuditLog(ctx, AuditLog{
				UserID:       ownerUserID,
				Username:     ownerUserID,
				Action:       "asset_work.auto_resume_rejected",
				ResourceType: "project_asset_work",
				ResourceID:   asset.ID,
				Result:       "success",
				Detail:       "cause=no_strong_candidate previous=needs_followup next=blocked",
			}); err != nil {
				return err
			}
		}
	}
	for _, group := range groups {
		for _, member := range group.Members {
			if member.ID == group.Representative.ID {
				continue
			}
			current, ok := existing[member.ID]
			if !ok {
				continue
			}
			if current.WorkState == AssetWorkComplete {
				continue
			}
			reason := fmt.Sprintf(
				"重复站点入口，由代表资产 %s 执行测试",
				firstNonEmptyString(group.Representative.Value, group.Representative.ID),
			)
			if _, err := db.ExecContext(
				ctx,
				`UPDATE project_asset_work
				 SET work_state = ?, state_reason = ?, priority = ?,
				     lease_owner = '', lease_conversation_id = '', lease_until = 0, updated_at = ?
				 WHERE project_id = ? AND asset_id = ?`,
				AssetWorkDerived,
				reason,
				group.Priority,
				now.Unix(),
				projectID,
				member.ID,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

func assetHTTPProbeBlockedReason(profile AssetHTTPProfile) string {
	switch strings.ToLower(strings.TrimSpace(profile.ProbeState)) {
	case AssetHTTPProbeFailed:
		reason := "HTTP 探测失败"
		if probeError := strings.TrimSpace(profile.ProbeError); probeError != "" {
			runes := []rune(probeError)
			if len(runes) > 160 {
				runes = runes[:160]
			}
			reason += "：" + string(runes)
		}
		return reason
	case AssetHTTPProbeRetryPending:
		return "等待 HTTP 探测重试"
	default:
		return assetHTTPProbeWaitReason
	}
}

func projectAssetWorkGroupContains(group projectAssetWorkGroup, assetID string) bool {
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return false
	}
	for _, member := range group.Members {
		if member.ID == assetID {
			return true
		}
	}
	return false
}

type projectAssetWorkGroup struct {
	Key            string
	Representative Asset
	Members        []Asset
	Priority       int
}

type AssetPortfolioSummary struct {
	Groups          int `json:"groups"`
	Representatives int `json:"representatives"`
	Duplicates      int `json:"duplicates"`
}

func (db *DB) FinalizeProjectAssetHTTPPortfolio(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) (AssetPortfolioSummary, error) {
	var summary AssetPortfolioSummary
	project, err := db.GetProject(ctx, strings.TrimSpace(projectID), strings.TrimSpace(ownerUserID))
	if err != nil {
		return summary, err
	}
	assets, err := db.ListProjectAssets(ctx, project.ID, project.OwnerUserID)
	if err != nil {
		return summary, err
	}
	profiles, err := db.listProjectHTTPProfileMap(ctx, project.ID)
	if err != nil {
		return summary, err
	}
	type candidate struct {
		asset    Asset
		profile  AssetHTTPProfile
		eligible bool
		rank     int
	}
	groups := map[string][]candidate{}
	oldRepresentatives := make(map[string]string)
	for _, asset := range assets {
		profile, ok := profiles[asset.ID]
		if !ok || profile.ProbeState != AssetHTTPProbeReady ||
			strings.TrimSpace(profile.Fingerprint) == "" {
			continue
		}
		if strings.TrimSpace(profile.DuplicateOfAsset) == "" {
			oldRepresentatives[profile.Fingerprint] = asset.ID
		}
		groups[profile.Fingerprint] = append(groups[profile.Fingerprint], candidate{
			asset:    asset,
			profile:  profile,
			eligible: assetTestingEligible(project.Scope, asset),
			rank:     assetRepresentativeRank(asset, profile),
		})
	}
	workRows, err := db.listProjectAssetWorkRows(ctx, project.ID, project.OwnerUserID)
	if err != nil {
		return summary, err
	}
	changes := make(map[string]string)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return summary, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE asset_http_profiles SET duplicate_of_asset_id = ''
		 WHERE project_id = ?`,
		project.ID,
	); err != nil {
		return summary, err
	}
	for fingerprint, items := range groups {
		sort.SliceStable(items, func(left, right int) bool {
			if items[left].eligible != items[right].eligible {
				return items[left].eligible
			}
			if items[left].rank != items[right].rank {
				return items[left].rank < items[right].rank
			}
			if items[left].profile.PriorityScore != items[right].profile.PriorityScore {
				return items[left].profile.PriorityScore > items[right].profile.PriorityScore
			}
			previousRepresentative := oldRepresentatives[fingerprint]
			if items[left].asset.ID == previousRepresentative &&
				items[right].asset.ID != previousRepresentative {
				return true
			}
			if items[right].asset.ID == previousRepresentative &&
				items[left].asset.ID != previousRepresentative {
				return false
			}
			if !items[left].asset.CreatedAt.Equal(items[right].asset.CreatedAt) {
				return items[left].asset.CreatedAt.Before(items[right].asset.CreatedAt)
			}
			return items[left].asset.ID < items[right].asset.ID
		})
		representativeID := items[0].asset.ID
		summary.Groups++
		summary.Representatives++
		for _, item := range items[1:] {
			oldRepresentative := strings.TrimSpace(oldRepresentatives[fingerprint])
			work := workRows[item.asset.ID]
			if assetRepresentativeTransferNeeded(
				&work,
				oldRepresentative != "" && oldRepresentative == item.asset.ID,
			) {
				changes[item.asset.ID] = representativeID
			}
			if _, err := tx.ExecContext(
				ctx,
				`UPDATE asset_http_profiles SET duplicate_of_asset_id = ?
				 WHERE project_id = ? AND asset_id = ? AND fingerprint = ?`,
				representativeID,
				project.ID,
				item.asset.ID,
				fingerprint,
			); err != nil {
				return summary, err
			}
			summary.Duplicates++
		}
	}
	for fromAssetID, toAssetID := range changes {
		if err := db.reconcileAssetRepresentativeChangeTx(
			ctx,
			tx,
			project.ID,
			project.OwnerUserID,
			fromAssetID,
			toAssetID,
			time.Now().UTC(),
		); err != nil {
			return summary, err
		}
	}
	if err := tx.Commit(); err != nil {
		return summary, err
	}
	if err := db.SyncProjectAssetWork(ctx, project.ID, project.OwnerUserID); err != nil {
		return summary, err
	}
	return summary, nil
}

func buildProjectAssetWorkGroups(
	assets []Asset,
	profiles map[string]AssetHTTPProfile,
) []projectAssetWorkGroup {
	grouped := make(map[string]*projectAssetWorkGroup, len(assets))
	order := make([]string, 0, len(assets))
	for _, asset := range assets {
		key := projectAssetWorkGroupKey(asset, profiles[asset.ID])
		group := grouped[key]
		if group == nil {
			group = &projectAssetWorkGroup{
				Key:            key,
				Representative: asset,
			}
			grouped[key] = group
			order = append(order, key)
		}
		group.Members = append(group.Members, asset)
		if betterAssetRepresentative(asset, group.Representative, profiles) {
			group.Representative = asset
		}
	}
	groups := make([]projectAssetWorkGroup, 0, len(order))
	for _, key := range order {
		group := grouped[key]
		for _, member := range group.Members {
			profile := profiles[member.ID]
			if profile.ProbeState == AssetHTTPProbeReady &&
				strings.TrimSpace(profile.Fingerprint) != "" &&
				strings.TrimSpace(profile.DuplicateOfAsset) == "" {
				group.Representative = member
				break
			}
		}
		group.Priority = projectAssetWorkPriority(group.Representative)
		profilePriority := 0
		hasProfile := false
		for _, member := range group.Members {
			if profile, ok := profiles[member.ID]; ok {
				if !hasProfile || profile.PriorityScore > profilePriority {
					profilePriority = profile.PriorityScore
				}
				hasProfile = true
			}
		}
		if hasProfile {
			group.Priority = max(0, group.Priority+profilePriority)
		}
		groups = append(groups, *group)
	}
	return groups
}

func (db *DB) projectAssetWorkGroups(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) ([]projectAssetWorkGroup, error) {
	assets, err := db.ListProjectAssets(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	profiles, err := db.listProjectHTTPProfileMap(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return buildProjectAssetWorkGroups(assets, profiles), nil
}

func resolveProjectAssetWorkGroup(
	groups []projectAssetWorkGroup,
	assetID string,
) (projectAssetWorkGroup, error) {
	assetID = strings.TrimSpace(assetID)
	for _, group := range groups {
		for _, member := range group.Members {
			if member.ID == assetID {
				return group, nil
			}
		}
	}
	return projectAssetWorkGroup{}, sql.ErrNoRows
}

func projectAssetWorkViewMap(
	groups []projectAssetWorkGroup,
	existing map[string]ProjectAssetWork,
) map[string]ProjectAssetWork {
	view := make(map[string]ProjectAssetWork, len(existing))
	for _, group := range groups {
		work, ok := existing[group.Representative.ID]
		if !ok {
			continue
		}
		for _, member := range group.Members {
			memberWork := work
			memberWork.AssetID = member.ID
			if member.ID != group.Representative.ID {
				memberWork.WorkState = AssetWorkDerived
				memberWork.StateReason = fmt.Sprintf(
					"重复站点入口，由代表资产 %s 执行测试；代表状态：%s",
					firstNonEmptyString(group.Representative.Value, group.Representative.ID),
					work.WorkState,
				)
				if reason := strings.TrimSpace(work.StateReason); reason != "" {
					memberWork.StateReason += "；" + reason
				}
			}
			view[member.ID] = memberWork
		}
	}
	return view
}

func projectAssetWorkGroupKey(asset Asset, profile AssetHTTPProfile) string {
	if profile.ProbeState == AssetHTTPProbeReady {
		if fingerprint := strings.TrimSpace(profile.Fingerprint); fingerprint != "" {
			return "fingerprint:" + fingerprint
		}
	}
	return "asset:" + asset.ID
}

func betterAssetRepresentative(
	candidate Asset,
	current Asset,
	profiles map[string]AssetHTTPProfile,
) bool {
	candidateRank := assetRepresentativeRank(candidate, profiles[candidate.ID])
	currentRank := assetRepresentativeRank(current, profiles[current.ID])
	if candidateRank != currentRank {
		return candidateRank < currentRank
	}
	if !candidate.CreatedAt.Equal(current.CreatedAt) {
		return candidate.CreatedAt.Before(current.CreatedAt)
	}
	return candidate.ID < current.ID
}

func assetRepresentativeRank(asset Asset, profile AssetHTTPProfile) int {
	kind := strings.ToLower(strings.TrimSpace(asset.Kind))
	value := strings.TrimSpace(firstNonEmptyString(asset.NormalizedValue, asset.Value))
	if kind == "url" {
		parsed, err := url.Parse(value)
		if err == nil {
			if strings.EqualFold(parsed.Scheme, "https") && (parsed.Path == "" || parsed.Path == "/") {
				return 0
			}
			if strings.EqualFold(parsed.Scheme, "http") && (parsed.Path == "" || parsed.Path == "/") {
				return 2
			}
			return 3 + len(parsed.Path)
		}
	}
	if kind == "domain" {
		return 1
	}
	if profile.Fingerprint != "" {
		return 10
	}
	return 20
}

func (db *DB) listProjectAssetWorkRows(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) (map[string]ProjectAssetWork, error) {
	rows, err := db.QueryContext(
		ctx,
		`SELECT w.project_id, w.owner_user_id, w.asset_id, a.name, a.kind, a.value,
		        a.quality_status, a.status, a.criticality, a.risk_score,
		        w.authorization_state, w.work_state, w.priority, w.state_reason,
		        w.lease_owner, w.lease_conversation_id, w.lease_until,
		        w.last_progress_at, w.focus_started_at, w.closeout_reason, w.created_at, w.updated_at
		 FROM project_asset_work w
		 JOIN assets a ON a.id = w.asset_id AND a.project_id = w.project_id AND a.owner_user_id = w.owner_user_id
		 WHERE w.project_id = ? AND w.owner_user_id = ?`,
		projectID,
		ownerUserID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := map[string]ProjectAssetWork{}
	for rows.Next() {
		item, scanErr := scanProjectAssetWork(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items[item.AssetID] = item
	}
	return items, rows.Err()
}

func (db *DB) ListProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) ([]ProjectAssetWork, error) {
	if err := db.SyncProjectAssetWork(ctx, projectID, ownerUserID); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT w.project_id, w.owner_user_id, w.asset_id, a.name, a.kind, a.value,
		        a.quality_status, a.status, a.criticality, a.risk_score,
		        w.authorization_state, w.work_state, w.priority, w.state_reason,
		        w.lease_owner, w.lease_conversation_id, w.lease_until,
		        w.last_progress_at, w.focus_started_at, w.closeout_reason, w.created_at, w.updated_at
		 FROM project_asset_work w
		 JOIN assets a ON a.id = w.asset_id AND a.project_id = w.project_id AND a.owner_user_id = w.owner_user_id
		 WHERE w.project_id = ? AND w.owner_user_id = ?
		 ORDER BY CASE w.work_state
		     WHEN 'active' THEN 0
		     WHEN 'testing' THEN 1
		     WHEN 'reopened' THEN 2
		     WHEN 'queued' THEN 3
		     WHEN 'needs_followup' THEN 4
		     WHEN 'awaiting_user' THEN 5
		     WHEN 'blocked' THEN 6
		     WHEN 'complete' THEN 7
		     ELSE 8
		   END, w.priority DESC, w.updated_at ASC`,
		projectID,
		ownerUserID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectAssetWork, 0)
	for rows.Next() {
		item, scanErr := scanProjectAssetWork(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ListAuthorizedProjectAssets returns the only assets that may enter the
// execution policy. Asset authorization is stricter than the project's asset
// inventory: inactive, out-of-scope and non-actionable assets remain visible in
// the UI but must not become policy scope entries.
func (db *DB) ListAuthorizedProjectAssets(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) ([]Asset, error) {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	if projectID == "" || ownerUserID == "" {
		return nil, fmt.Errorf("项目或用户不能为空")
	}
	project, err := db.GetProject(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	assets, err := db.ListProjectAssets(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	authorized := make([]Asset, 0, len(assets))
	for _, asset := range assets {
		if !assetTestingEligible(project.Scope, asset) {
			continue
		}
		authorized = append(authorized, asset)
	}
	return authorized, nil
}

// ProjectHasAssetWork reports whether this project has been projected into the
// asset work state. It lets legacy sessions fall back to the old hypothesis
// queue only when no asset isolation state exists at all.
func (db *DB) ProjectHasAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) (bool, error) {
	var exists bool
	err := db.QueryRowContext(
		ctx,
		`SELECT EXISTS(
			SELECT 1 FROM project_asset_work
			WHERE project_id = ? AND owner_user_id = ?
		)`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
	).Scan(&exists)
	return exists, err
}

func (db *DB) GetProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
) (*ProjectAssetWork, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT w.project_id, w.owner_user_id, w.asset_id, a.name, a.kind, a.value,
		        a.quality_status, a.status, a.criticality, a.risk_score,
		        w.authorization_state, w.work_state, w.priority, w.state_reason,
		        w.lease_owner, w.lease_conversation_id, w.lease_until,
		        w.last_progress_at, w.focus_started_at, w.closeout_reason, w.created_at, w.updated_at
		 FROM project_asset_work w
		 JOIN assets a ON a.id = w.asset_id AND a.project_id = w.project_id AND a.owner_user_id = w.owner_user_id
		 WHERE w.project_id = ? AND w.owner_user_id = ? AND w.asset_id = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(assetID),
	)
	item, err := scanProjectAssetWork(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) GetActiveProjectAssetWorkForConversation(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
) (*ProjectAssetWork, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT w.project_id, w.owner_user_id, w.asset_id, a.name, a.kind, a.value,
		        a.quality_status, a.status, a.criticality, a.risk_score,
		        w.authorization_state, w.work_state, w.priority, w.state_reason,
		        w.lease_owner, w.lease_conversation_id, w.lease_until,
		        w.last_progress_at, w.focus_started_at, w.closeout_reason, w.created_at, w.updated_at
		 FROM project_asset_work w
		 JOIN assets a ON a.id = w.asset_id AND a.project_id = w.project_id AND a.owner_user_id = w.owner_user_id
		 WHERE w.project_id = ? AND w.owner_user_id = ? AND w.lease_conversation_id = ?
		   AND w.lease_until > ?
		   AND w.work_state IN ('active', 'testing', 'needs_followup')
		 ORDER BY w.updated_at DESC LIMIT 1`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(conversationID),
		time.Now().UTC().Unix(),
	)
	item, err := scanProjectAssetWork(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) ListActiveProjectAssetWorksForConversation(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
) ([]ProjectAssetWork, error) {
	rows, err := db.QueryContext(
		ctx,
		`SELECT w.project_id, w.owner_user_id, w.asset_id, a.name, a.kind, a.value,
		        a.quality_status, a.status, a.criticality, a.risk_score,
		        w.authorization_state, w.work_state, w.priority, w.state_reason,
		        w.lease_owner, w.lease_conversation_id, w.lease_until,
		        w.last_progress_at, w.focus_started_at, w.closeout_reason, w.created_at, w.updated_at
		 FROM project_asset_work w
		 JOIN assets a ON a.id = w.asset_id AND a.project_id = w.project_id AND a.owner_user_id = w.owner_user_id
		 WHERE w.project_id = ? AND w.owner_user_id = ? AND w.lease_conversation_id = ?
		   AND w.lease_until > ?
		   AND w.work_state IN ('active', 'testing', 'needs_followup')
		 ORDER BY CASE WHEN w.focus_started_at > 0 THEN w.focus_started_at ELSE w.created_at END ASC,
		          w.priority DESC, w.updated_at DESC, w.asset_id ASC`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(conversationID),
		time.Now().UTC().Unix(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectAssetWork, 0)
	for rows.Next() {
		item, scanErr := scanProjectAssetWork(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ClaimNextProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	ttl time.Duration,
) (*ProjectAssetWork, error) {
	return db.claimNextProjectAssetWork(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		ttl,
		nil,
		0,
	)
}

func (db *DB) ProjectAssetAutoResumeCandidate(
	ctx context.Context,
	projectID string,
	assetID string,
) (ProjectAssetResumeCandidate, bool, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	if projectID == "" || assetID == "" {
		return ProjectAssetResumeCandidate{}, false, nil
	}
	var candidate ProjectAssetResumeCandidate
	err := db.QueryRowContext(
		ctx,
		`WITH `+autoResumeCandidatesCTE+`
		 SELECT hypothesis_id, dimension, source_node_id, source_kind
		 FROM auto_resume_candidates
		 WHERE project_id = ? AND asset_id = ?
		 ORDER BY priority DESC, created_at ASC, hypothesis_id, source_node_id
		 LIMIT 1`,
		projectID,
		assetID,
	).Scan(
		&candidate.HypothesisID,
		&candidate.Dimension,
		&candidate.SourceNodeID,
		&candidate.SourceKind,
	)
	if err == sql.ErrNoRows {
		return ProjectAssetResumeCandidate{}, false, nil
	}
	if err != nil {
		return ProjectAssetResumeCandidate{}, false, err
	}
	return candidate, true, nil
}

func (db *DB) SwitchProjectAssetFocus(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	fromAssetID string,
	toAssetID string,
	reason string,
	ttl time.Duration,
) (*ProjectAssetWork, int64, error) {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	conversationID = strings.TrimSpace(conversationID)
	leaseOwner = strings.TrimSpace(leaseOwner)
	fromAssetID = strings.TrimSpace(fromAssetID)
	toAssetID = strings.TrimSpace(toAssetID)
	reason = strings.TrimSpace(reason)
	if projectID == "" || ownerUserID == "" || conversationID == "" || leaseOwner == "" || toAssetID == "" {
		return nil, 0, fmt.Errorf("项目、用户、会话、租约和优先资产不能为空")
	}
	if fromAssetID == toAssetID {
		return nil, 0, fmt.Errorf("目标资产已经是当前焦点")
	}
	if reason == "" {
		reason = "用户指定优先测试资产"
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, ownerUserID); err != nil {
		return nil, 0, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	row := tx.QueryRowContext(
		ctx,
		`WITH `+autoResumeCandidatesCTE+`
		 UPDATE project_asset_work
		 SET work_state = 'active', state_reason = ?, lease_owner = ?, lease_conversation_id = ?,
		     lease_until = ?, last_progress_at = ?,
		     focus_started_at = CASE
		       WHEN focus_started_at = 0 OR work_state IN ('reopened', 'needs_followup')
		       THEN ?
		       ELSE focus_started_at
		     END,
		     closeout_reason = '', updated_at = ?
		 WHERE (project_id, asset_id) = (
			SELECT candidate.project_id, candidate.asset_id
			FROM project_asset_work AS candidate
			WHERE candidate.project_id = ? AND candidate.owner_user_id = ?
			  AND candidate.asset_id = ?
			  AND candidate.authorization_state = 'authorized'
			  AND candidate.work_state IN ('queued', 'reopened', 'needs_followup')
			  AND EXISTS (
			    SELECT 1 FROM asset_http_profiles ready_asset
			    WHERE ready_asset.project_id = candidate.project_id
			      AND ready_asset.asset_id = candidate.asset_id
			      AND ready_asset.probe_state = 'triage_ready'
			  )
			  AND `+autoResumeClaimableSQL("candidate")+`
			  AND (candidate.lease_until = 0 OR candidate.lease_until <= ?)
			LIMIT 1
		 )
		 RETURNING project_id, owner_user_id, asset_id,
		           authorization_state, work_state, priority, state_reason,
		           lease_owner, lease_conversation_id, lease_until,
		           last_progress_at, focus_started_at, closeout_reason, created_at, updated_at`,
		reason,
		leaseOwner,
		conversationID,
		now.Add(ttl).Unix(),
		now.Unix(),
		now.Unix(),
		now.Unix(),
		projectID,
		ownerUserID,
		toAssetID,
		now.Unix(),
	)
	target, err := scanProjectAssetWorkLease(row)
	if err == sql.ErrNoRows {
		return nil, 0, fmt.Errorf("目标资产当前不可领取")
	}
	if err != nil {
		return nil, 0, err
	}
	var pausedTests int64
	if fromAssetID != "" {
		rows, err := tx.QueryContext(
			ctx,
			`SELECT intent_id FROM project_test_results
			 WHERE project_id = ? AND origin_conversation_id = ? AND asset_id = ?
			   AND (execution_state = 'running' OR status = 'running')
			   AND intent_id <> ''`,
			projectID,
			conversationID,
			fromAssetID,
		)
		if err != nil {
			return nil, 0, err
		}
		intentIDs := make([]string, 0)
		for rows.Next() {
			intentID := ""
			if err := rows.Scan(&intentID); err != nil {
				_ = rows.Close()
				return nil, 0, err
			}
			if intentID = strings.TrimSpace(intentID); intentID != "" {
				intentIDs = append(intentIDs, intentID)
			}
		}
		if err := rows.Close(); err != nil {
			return nil, 0, err
		}
		pauseReason := ProjectHypothesisPrioritySwitchPrefix + reason
		pauseResult, err := tx.ExecContext(
			ctx,
			`UPDATE project_test_results
			 SET status = 'paused', execution_state = 'paused', state_reason = ?, updated_at = ?
			 WHERE project_id = ? AND origin_conversation_id = ? AND asset_id = ?
			   AND (execution_state = 'running' OR status = 'running')`,
			pauseReason,
			now.Unix(),
			projectID,
			conversationID,
			fromAssetID,
		)
		if err != nil {
			return nil, 0, err
		}
		pausedTests, _ = pauseResult.RowsAffected()
		if len(intentIDs) > 0 {
			args := buildIDArgs([]interface{}{now.Unix(), projectID}, intentIDs)
			if _, err := tx.ExecContext(
				ctx,
				`UPDATE project_graph_nodes
				 SET status = 'paused', updated_at = ?
				 WHERE project_id = ? AND kind = 'intent'
				   AND id IN (`+placeholders(len(intentIDs))+`)`,
				args...,
			); err != nil {
				return nil, 0, err
			}
		}
		release, err := tx.ExecContext(
			ctx,
			`UPDATE project_asset_work
			 SET work_state = 'queued', state_reason = ?, lease_owner = '',
			     lease_conversation_id = '', lease_until = 0,
			     last_progress_at = ?, updated_at = ?
			 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
			   AND lease_conversation_id = ?`,
			reason,
			now.Unix(),
			now.Unix(),
			projectID,
			ownerUserID,
			fromAssetID,
			conversationID,
		)
		if err != nil {
			return nil, 0, err
		}
		if affected, rowsErr := release.RowsAffected(); rowsErr != nil {
			return nil, 0, rowsErr
		} else if affected == 0 {
			return nil, 0, fmt.Errorf("原资产焦点已变化，切换取消")
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	full, err := db.GetProjectAssetWork(ctx, projectID, ownerUserID, target.AssetID)
	if err != nil {
		return nil, 0, err
	}
	if full == nil {
		return nil, 0, fmt.Errorf("优先资产领取后读取失败")
	}
	return full, pausedTests, nil
}

func (db *DB) ClaimNextProjectAssetWorkExcluding(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	ttl time.Duration,
	excludedAssetIDs []string,
) (*ProjectAssetWork, error) {
	return db.claimProjectAssetWork(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		ttl,
		excludedAssetIDs,
		0,
	)
}

func (db *DB) ClaimNextProjectAssetWorkForConversationWindow(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	ttl time.Duration,
	maxActiveAssets int,
	excludedAssetIDs []string,
) (*ProjectAssetWork, error) {
	return db.claimProjectAssetWork(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		ttl,
		excludedAssetIDs,
		maxActiveAssets,
	)
}

func (db *DB) claimNextProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	ttl time.Duration,
	excludedAssetIDs []string,
	maxActiveAssets int,
) (*ProjectAssetWork, error) {
	return db.claimProjectAssetWork(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		ttl,
		excludedAssetIDs,
		maxActiveAssets,
	)
}

func (db *DB) claimProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	ttl time.Duration,
	excludedAssetIDs []string,
	maxActiveAssets int,
) (*ProjectAssetWork, error) {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	conversationID = strings.TrimSpace(conversationID)
	leaseOwner = strings.TrimSpace(leaseOwner)
	if projectID == "" || ownerUserID == "" || conversationID == "" || leaseOwner == "" {
		return nil, fmt.Errorf("项目、用户、会话和租约所有者不能为空")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if maxActiveAssets < 0 {
		maxActiveAssets = 0
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, ownerUserID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	windowFilter := ""
	windowArgs := make([]interface{}, 0, 3)
	if maxActiveAssets > 0 {
		windowFilter = ` AND (
			SELECT COUNT(*) FROM project_asset_work AS held
			WHERE held.project_id = candidate.project_id
			  AND held.owner_user_id = candidate.owner_user_id
			  AND held.lease_conversation_id = ?
			  AND held.lease_until > ?
			  AND held.work_state IN ('active', 'testing', 'needs_followup')
		) < ?`
		windowArgs = append(windowArgs, conversationID, now.Unix(), maxActiveAssets)
	}
	excludedFilter := ""
	excludedArgs := make([]interface{}, 0, len(excludedAssetIDs))
	if len(excludedAssetIDs) > 0 {
		excludedFilter = " AND candidate.asset_id NOT IN (" + placeholders(len(excludedAssetIDs)) + ")"
		for _, assetID := range excludedAssetIDs {
			excludedArgs = append(excludedArgs, strings.TrimSpace(assetID))
		}
	}
	queryArgs := []interface{}{
		leaseOwner,
		conversationID,
		now.Add(ttl).Unix(),
		now.Unix(),
		now.Unix(),
		now.Unix(),
		projectID,
		ownerUserID,
	}
	queryArgs = append(queryArgs, windowArgs...)
	queryArgs = append(queryArgs, excludedArgs...)
	queryArgs = append(queryArgs, now.Unix(), conversationID)
	row := db.QueryRowContext(
		ctx,
		`WITH `+autoResumeCandidatesCTE+`
		 UPDATE project_asset_work
		 SET work_state = 'active', lease_owner = ?, lease_conversation_id = ?,
			     lease_until = ?, last_progress_at = ?,
			     focus_started_at = CASE
			       WHEN focus_started_at = 0 OR work_state IN ('reopened', 'needs_followup')
			       THEN ?
			       ELSE focus_started_at
			     END,
			     updated_at = ?
		 WHERE (project_id, asset_id) = (
			SELECT candidate.project_id, candidate.asset_id
			FROM project_asset_work AS candidate
			WHERE candidate.project_id = ? AND candidate.owner_user_id = ?
			  `+windowFilter+`
			  `+excludedFilter+`
			  AND candidate.authorization_state = 'authorized'
			  AND EXISTS (
			    SELECT 1 FROM assets asset
			    WHERE asset.id = candidate.asset_id
			      AND asset.project_id = candidate.project_id
			      AND asset.kind IN ('url', 'domain', 'ip', 'host')
			  )
			  AND EXISTS (
			    SELECT 1 FROM asset_http_profiles ready_asset
			    WHERE ready_asset.project_id = candidate.project_id
			      AND ready_asset.asset_id = candidate.asset_id
			      AND ready_asset.probe_state = 'triage_ready'
			  )
			  AND candidate.work_state IN ('queued', 'reopened', 'needs_followup')
			  AND `+autoResumeClaimableSQL("candidate")+`
			  AND (candidate.lease_until = 0 OR candidate.lease_until <= ?)
				ORDER BY CASE candidate.work_state
				           WHEN 'queued' THEN 0
				           WHEN 'reopened' THEN 0
				           WHEN 'needs_followup' THEN 1
				           ELSE 2
				         END,
				         EXISTS (
				           SELECT 1
				           FROM project_test_results AS ready
				           WHERE ready.project_id = candidate.project_id
				             AND ready.asset_id = candidate.asset_id
				             AND ready.origin_conversation_id = ?
				             AND (
				               ready.execution_state = 'open'
				               OR ready.status = 'untested'
				             )
				         ) DESC,
				         candidate.priority DESC,
				         candidate.updated_at ASC,
				         candidate.asset_id ASC
			LIMIT 1
		 )
		 RETURNING project_id, owner_user_id, asset_id,
		           authorization_state, work_state, priority, state_reason,
		           lease_owner, lease_conversation_id, lease_until,
			           last_progress_at, focus_started_at, closeout_reason, created_at, updated_at`,
		queryArgs...,
	)
	item, err := scanProjectAssetWorkLease(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	full, err := db.GetProjectAssetWork(ctx, projectID, ownerUserID, item.AssetID)
	if err != nil {
		return nil, err
	}
	if full != nil {
		return full, nil
	}
	return &item, nil
}

func (db *DB) RenewProjectAssetWorkLease(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	conversationID string,
	leaseOwner string,
	ttl time.Duration,
) error {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET lease_until = ?, last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
		   AND lease_conversation_id = ? AND lease_owner = ? AND lease_until >= ?
		   AND work_state IN ('active', 'testing', 'needs_followup')`,
		now.Add(ttl).Unix(),
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(conversationID),
		strings.TrimSpace(leaseOwner),
		now.Unix(),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrAssetLeaseLost
	}
	return nil
}

// AdoptProjectAssetWorkLease transfers an active lease to a new run of the same
// conversation. The caller must already have recovered the conversation's
// orchestration lease.
func (db *DB) AdoptProjectAssetWorkLease(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	conversationID string,
	previousOwner string,
	newOwner string,
	ttl time.Duration,
) error {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	assetID = strings.TrimSpace(assetID)
	conversationID = strings.TrimSpace(conversationID)
	previousOwner = strings.TrimSpace(previousOwner)
	newOwner = strings.TrimSpace(newOwner)
	if projectID == "" || ownerUserID == "" || assetID == "" ||
		conversationID == "" || previousOwner == "" || newOwner == "" {
		return ErrAssetLeaseLost
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET lease_owner = ?, lease_until = ?, last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
		   AND lease_conversation_id = ? AND lease_owner = ?
		   AND authorization_state = 'authorized'
		   AND work_state IN ('active', 'testing', 'needs_followup')`,
		newOwner,
		now.Add(ttl).Unix(),
		now.Unix(),
		now.Unix(),
		projectID,
		ownerUserID,
		assetID,
		conversationID,
		previousOwner,
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrAssetLeaseLost
	}
	return nil
}

func (db *DB) MarkProjectAssetWorkTesting(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	conversationID string,
	leaseOwner string,
) error {
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = 'testing', updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
		   AND lease_conversation_id = ? AND lease_owner = ? AND lease_until >= ?`,
		time.Now().UTC().Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(conversationID),
		strings.TrimSpace(leaseOwner),
		time.Now().UTC().Unix(),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrAssetLeaseLost
	}
	return nil
}

// ClaimNextProjectHypothesisForConversationAssetLease atomically renews the
// current asset lease, claims one hypothesis, and marks the asset testing.
func (db *DB) ClaimNextProjectHypothesisForConversationAssetLease(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	assetID string,
	ttl time.Duration,
) (*ProjectTestResult, error) {
	return db.claimProjectHypothesisForConversationAssetLease(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		assetID,
		"",
		ttl,
	)
}

func (db *DB) ClaimProjectHypothesisForConversationAssetLease(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	assetID string,
	hypothesisID string,
	ttl time.Duration,
) (*ProjectTestResult, error) {
	return db.claimProjectHypothesisForConversationAssetLease(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		assetID,
		hypothesisID,
		ttl,
	)
}

func (db *DB) claimProjectHypothesisForConversationAssetLease(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	assetID string,
	hypothesisID string,
	ttl time.Duration,
) (*ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	conversationID = strings.TrimSpace(conversationID)
	leaseOwner = strings.TrimSpace(leaseOwner)
	assetID = strings.TrimSpace(assetID)
	hypothesisID = strings.TrimSpace(hypothesisID)
	if projectID == "" || ownerUserID == "" || conversationID == "" ||
		leaseOwner == "" || assetID == "" {
		return nil, ErrAssetLeaseLost
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET lease_until = ?, last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
		   AND lease_conversation_id = ? AND lease_owner = ? AND lease_until >= ?
		   AND authorization_state = 'authorized'
		   AND work_state IN ('active', 'testing', 'needs_followup')`,
		now.Add(ttl).Unix(),
		now.Unix(),
		now.Unix(),
		projectID,
		ownerUserID,
		assetID,
		conversationID,
		leaseOwner,
		now.Unix(),
	)
	if err != nil {
		return nil, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrAssetLeaseLost
	}

	hypothesis, err := claimNextProjectHypothesisWithQuerier(
		ctx,
		tx,
		projectID,
		conversationID,
		assetID,
		hypothesisID,
		false,
		" AND candidate.execution_scope = '"+ProjectExecutionScopeWebAsset+"'",
	)
	if err != nil {
		return nil, err
	}
	if hypothesis != nil {
		result, err = tx.ExecContext(
			ctx,
			`UPDATE project_asset_work
			 SET work_state = 'testing', updated_at = ?
			 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
			   AND lease_conversation_id = ? AND lease_owner = ? AND lease_until >= ?`,
			now.Unix(),
			projectID,
			ownerUserID,
			assetID,
			conversationID,
			leaseOwner,
			now.Unix(),
		)
		if err != nil {
			return nil, err
		}
		affected, err = result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if affected == 0 {
			return nil, ErrAssetLeaseLost
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return hypothesis, nil
}

func (db *DB) UpdateProjectAssetWorkState(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	state string,
	reason string,
) error {
	state, ok := NormalizeAssetWorkState(state)
	if !ok {
		return fmt.Errorf("资产工作状态不合法")
	}
	now := time.Now().UTC()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, state_reason = ?, lease_owner = '', lease_conversation_id = '',
		     lease_until = 0, last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?`,
		state,
		strings.TrimSpace(reason),
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(assetID),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	if isClosedAssetWorkState(state) {
		if _, err := blockOpenProjectHypothesesForAssetTx(
			ctx,
			tx,
			projectID,
			assetID,
			reason,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func isClosedAssetWorkState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case AssetWorkBlocked, AssetWorkAwaitingUser, AssetWorkComplete:
		return true
	default:
		return false
	}
}

func blockOpenProjectHypothesesForAssetTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	assetID string,
	reason string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	reason = strings.TrimSpace(reason)
	if projectID == "" || assetID == "" {
		return 0, nil
	}
	if reason == "" {
		reason = "资产已关闭，未执行意图停止领取"
	}
	reason = "asset_closed: " + reason
	now := time.Now().UTC().Unix()
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'blocked',
		     execution_state = 'blocked',
		     outcome_state = 'unknown',
		     state_reason = ?,
		     last_finished_at = ?,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ?
		   AND (
		     status IN ('untested', 'paused')
		     OR execution_state IN ('open', 'paused')
		   )`,
		reason,
		now,
		now,
		projectID,
		assetID,
	)
	if err != nil {
		return 0, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'blocked',
		     detail = CASE
		       WHEN TRIM(detail) = '' THEN ?
		       WHEN instr(detail, ?) > 0 THEN detail
		       ELSE detail || char(10) || char(10) || ?
		     END,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ? AND kind = 'intent'
		   AND status IN ('open', 'paused', 'capacity_blocked')`,
		"状态原因："+reason,
		reason,
		"状态原因："+reason,
		now,
		projectID,
		assetID,
	); err != nil {
		return 0, err
	}
	return affected, nil
}

func (db *DB) RecentTerminalProjectTestResultsByAsset(
	ctx context.Context,
	projectID string,
	assetID string,
	since time.Time,
	limit int,
) ([]ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	if projectID == "" || assetID == "" {
		return nil, fmt.Errorf("项目和资产不能为空")
	}
	if limit <= 0 || limit > 20 {
		limit = 2
	}
	if since.IsZero() {
		since = time.Now().UTC().Add(-10 * time.Minute)
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ? AND asset_id = ?
		   AND status IN ('tested_clean', 'confirmed', 'blocked', 'suspicious', 'stopped', 'exhausted')
		   AND COALESCE(NULLIF(last_finished_at, 0), updated_at) >= ?
		 ORDER BY
			CASE WHEN last_finished_at > 0 THEN last_finished_at ELSE updated_at END DESC,
			updated_at DESC, id DESC
		 LIMIT ?`,
		projectID,
		assetID,
		since.UTC().Unix(),
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0, limit)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ProjectAssetWorkBlocked(
	ctx context.Context,
	projectID string,
	assetID string,
) (bool, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	if projectID == "" || assetID == "" {
		return false, nil
	}
	var state string
	err := db.QueryRowContext(
		ctx,
		`SELECT work_state FROM project_asset_work
		 WHERE project_id = ? AND asset_id = ?
		 LIMIT 1`,
		projectID,
		assetID,
	).Scan(&state)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(state)) {
	case AssetWorkBlocked, AssetWorkAwaitingUser:
		return true, nil
	default:
		return false, nil
	}
}

// BlockProjectAssetForAccessFailure atomically blocks the asset work item and
// every non-terminal intent that belongs to it.
func (db *DB) BlockProjectAssetForAccessFailure(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	reason string,
) (int, error) {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	assetID = strings.TrimSpace(assetID)
	reason = strings.TrimSpace(reason)
	if projectID == "" || ownerUserID == "" || assetID == "" || reason == "" {
		return 0, fmt.Errorf("项目、用户、资产和阻断原因不能为空")
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, ownerUserID); err != nil {
		return 0, err
	}
	blockedDetail := AssetAccessBlockedReasonPrefix + ": " + reason
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var state string
	if err := tx.QueryRowContext(
		ctx,
		`SELECT work_state FROM project_asset_work
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?`,
		projectID,
		ownerUserID,
		assetID,
	).Scan(&state); err != nil {
		return 0, err
	}
	switch strings.ToLower(strings.TrimSpace(state)) {
	case AssetWorkBlocked, AssetWorkAwaitingUser:
		return 0, nil
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'blocked',
		     execution_state = 'blocked',
		     state_reason = ?,
		     last_finished_at = ?,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ?
		   AND status IN ('untested', 'running', 'paused', 'blocked', 'suspicious', 'exhausted')`,
		blockedDetail,
		now.Unix(),
		now.Unix(),
		projectID,
		assetID,
	); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'blocked',
		     detail = CASE
		       WHEN TRIM(detail) = '' THEN ?
		       ELSE detail || char(10) || char(10) || ?
		     END,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ? AND kind = 'intent'
		   AND status IN ('untested', 'open', 'running', 'paused', 'blocked', 'capacity_blocked')`,
		blockedDetail,
		blockedDetail,
		now.Unix(),
		projectID,
		assetID,
	)
	if err != nil {
		return 0, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, state_reason = ?,
		     lease_owner = '', lease_conversation_id = '', lease_until = 0,
		     last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?`,
		AssetWorkBlocked,
		blockedDetail,
		now.Unix(),
		now.Unix(),
		projectID,
		ownerUserID,
		assetID,
	); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(affected), nil
}

func (db *DB) StopProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	reason string,
) (*ProjectAssetStopResult, error) {
	projectID = strings.TrimSpace(projectID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	assetID = strings.TrimSpace(assetID)
	reason = strings.TrimSpace(reason)
	if projectID == "" || ownerUserID == "" || assetID == "" {
		return nil, fmt.Errorf("项目、用户和资产不能为空")
	}
	if reason == "" {
		reason = "用户停止资产探测"
	}
	if err := db.SyncProjectAssetWork(ctx, projectID, ownerUserID); err != nil {
		return nil, err
	}
	groups, err := db.projectAssetWorkGroups(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	group, err := resolveProjectAssetWorkGroup(groups, assetID)
	if err != nil {
		return nil, err
	}
	effectiveAssetID := group.Representative.ID
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var currentState string
	if err := tx.QueryRowContext(
		ctx,
		`SELECT work_state FROM project_asset_work
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?`,
		projectID,
		ownerUserID,
		effectiveAssetID,
	).Scan(&currentState); err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(currentState)) {
	case AssetWorkQueued, AssetWorkActive, AssetWorkTesting,
		AssetWorkNeedsFollowup, AssetWorkReopened:
	default:
		return nil, ErrAssetWorkNotStoppable
	}

	now := time.Now().UTC()
	var stoppedTests, stoppedIntents int64
	for _, member := range group.Members {
		testResult, err := tx.ExecContext(
			ctx,
			`UPDATE project_test_results
			 SET status = 'stopped', execution_state = 'stopped',
			     outcome_state = CASE WHEN status = 'suspicious' THEN outcome_state ELSE 'unknown' END,
			     state_reason = ?, last_finished_at = ?, updated_at = ?
			 WHERE project_id = ? AND asset_id = ?
			   AND status IN ('untested', 'running', 'paused', 'blocked', 'suspicious', 'exhausted')`,
			AssetUserStopReason,
			now.Unix(),
			now.Unix(),
			projectID,
			member.ID,
		)
		if err != nil {
			return nil, err
		}
		affected, err := testResult.RowsAffected()
		if err != nil {
			return nil, err
		}
		stoppedTests += affected
		intentResult, err := tx.ExecContext(
			ctx,
			`UPDATE project_graph_nodes
			 SET status = 'stopped',
			     detail = CASE
			       WHEN TRIM(detail) = '' THEN ?
			       ELSE detail || char(10) || char(10) || ?
			     END,
			     updated_at = ?
			 WHERE project_id = ? AND asset_id = ? AND kind = 'intent'
			   AND status IN ('open', 'running', 'paused', 'capacity_blocked')`,
			reason,
			reason,
			now.Unix(),
			projectID,
			member.ID,
		)
		if err != nil {
			return nil, err
		}
		affected, err = intentResult.RowsAffected()
		if err != nil {
			return nil, err
		}
		stoppedIntents += affected
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, state_reason = ?,
		     lease_owner = '', lease_conversation_id = '', lease_until = 0,
		     last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?`,
		AssetWorkBlocked,
		reason,
		now.Unix(),
		now.Unix(),
		projectID,
		ownerUserID,
		effectiveAssetID,
	)
	if err != nil {
		return nil, err
	}
	if affected, rowsErr := result.RowsAffected(); rowsErr != nil {
		return nil, rowsErr
	} else if affected == 0 {
		return nil, sql.ErrNoRows
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &ProjectAssetStopResult{
		AssetID:        effectiveAssetID,
		StoppedIntents: stoppedIntents,
		StoppedTests:   stoppedTests,
	}, nil
}

func (db *DB) ReleaseProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	conversationID string,
	leaseOwner string,
	state string,
	reason string,
) error {
	state, ok := NormalizeAssetWorkState(state)
	if !ok {
		return fmt.Errorf("资产工作状态不合法")
	}
	now := time.Now().UTC()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, state_reason = ?, lease_owner = '', lease_conversation_id = '',
		     lease_until = 0, last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
		   AND lease_conversation_id = ? AND lease_owner = ?`,
		state,
		strings.TrimSpace(reason),
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(conversationID),
		strings.TrimSpace(leaseOwner),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		_ = tx.Rollback()
		current, readErr := db.GetProjectAssetWork(ctx, projectID, ownerUserID, assetID)
		if readErr != nil {
			return readErr
		}
		if current == nil ||
			(current.LeaseOwner == "" && current.LeaseConversationID == "") {
			return nil
		}
		return fmt.Errorf("资产工作项不存在或租约不属于当前会话")
	}
	if isClosedAssetWorkState(state) {
		if _, err := blockOpenProjectHypothesesForAssetTx(ctx, tx, projectID, assetID, reason); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (db *DB) ReleaseProjectAssetWorksForConversation(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	state string,
	reason string,
) (int64, error) {
	if strings.TrimSpace(leaseOwner) == "" {
		return 0, fmt.Errorf("释放资产租约需要 lease_owner")
	}
	state, ok := NormalizeAssetWorkState(state)
	if !ok {
		return 0, fmt.Errorf("资产工作状态不合法")
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, state_reason = ?, lease_owner = '', lease_conversation_id = '',
		     lease_until = 0, last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND lease_conversation_id = ? AND lease_owner = ?
		   AND work_state IN ('active', 'testing', 'needs_followup')`,
		state,
		strings.TrimSpace(reason),
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(conversationID),
		strings.TrimSpace(leaseOwner),
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (db *DB) CompleteProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	conversationID string,
	leaseOwner string,
	reason string,
) error {
	now := time.Now().UTC()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = 'complete', state_reason = '关闭门禁通过', closeout_reason = ?,
		     lease_owner = '', lease_conversation_id = '', lease_until = 0,
		     last_progress_at = ?, updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?
		   AND lease_conversation_id = ? AND lease_owner = ?`,
		strings.TrimSpace(reason),
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(conversationID),
		strings.TrimSpace(leaseOwner),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		_ = tx.Rollback()
		current, readErr := db.GetProjectAssetWork(ctx, projectID, ownerUserID, assetID)
		if readErr != nil {
			return readErr
		}
		if current == nil ||
			(current.LeaseOwner == "" && current.LeaseConversationID == "") {
			return nil
		}
		return fmt.Errorf("资产工作项不存在或租约不属于当前会话")
	}
	if _, err := blockOpenProjectHypothesesForAssetTx(ctx, tx, projectID, assetID, reason); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) ReopenProjectAssetWork(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	assetID string,
	reason string,
) error {
	return db.UpdateProjectAssetWorkState(
		ctx,
		projectID,
		ownerUserID,
		assetID,
		AssetWorkReopened,
		reason,
	)
}

func scanProjectAssetWork(scanner interface{ Scan(...interface{}) error }) (ProjectAssetWork, error) {
	var item ProjectAssetWork
	var leaseUntil, lastProgress, focusStarted, createdAt, updatedAt int64
	err := scanner.Scan(
		&item.ProjectID,
		&item.OwnerUserID,
		&item.AssetID,
		&item.AssetName,
		&item.AssetKind,
		&item.AssetValue,
		&item.QualityStatus,
		&item.AssetStatus,
		&item.Criticality,
		&item.RiskScore,
		&item.AuthorizationState,
		&item.WorkState,
		&item.Priority,
		&item.StateReason,
		&item.LeaseOwner,
		&item.LeaseConversationID,
		&leaseUntil,
		&lastProgress,
		&focusStarted,
		&item.CloseoutReason,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return item, err
	}
	item.LeaseUntil = unixTime(leaseUntil)
	item.LastProgressAt = unixTime(lastProgress)
	item.FocusStartedAt = unixTime(focusStarted)
	item.CreatedAt = unixTime(createdAt)
	item.UpdatedAt = unixTime(updatedAt)
	return item, nil
}

func scanProjectAssetWorkLease(scanner interface{ Scan(...interface{}) error }) (ProjectAssetWork, error) {
	var item ProjectAssetWork
	var leaseUntil, lastProgress, focusStarted, createdAt, updatedAt int64
	err := scanner.Scan(
		&item.ProjectID,
		&item.OwnerUserID,
		&item.AssetID,
		&item.AuthorizationState,
		&item.WorkState,
		&item.Priority,
		&item.StateReason,
		&item.LeaseOwner,
		&item.LeaseConversationID,
		&leaseUntil,
		&lastProgress,
		&focusStarted,
		&item.CloseoutReason,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return item, err
	}
	item.LeaseUntil = unixTime(leaseUntil)
	item.LastProgressAt = unixTime(lastProgress)
	item.FocusStartedAt = unixTime(focusStarted)
	item.CreatedAt = unixTime(createdAt)
	item.UpdatedAt = unixTime(updatedAt)
	return item, nil
}

func isActionableAssetKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "ip", "domain", "url", "source":
		return true
	default:
		return false
	}
}

func assetRequiresHTTPProbe(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "ip", "domain", "url", "host":
		return true
	default:
		return false
	}
}

func assetHTTPProfileReady(profile AssetHTTPProfile) bool {
	return strings.EqualFold(strings.TrimSpace(profile.ProbeState), AssetHTTPProbeReady)
}

func isActiveAssetWork(item ProjectAssetWork) bool {
	return item.WorkState == AssetWorkActive ||
		item.WorkState == AssetWorkTesting ||
		item.WorkState == AssetWorkNeedsFollowup
}

func projectAssetWorkPriority(asset Asset) int {
	score := asset.RiskScore
	switch strings.ToLower(strings.TrimSpace(asset.Criticality)) {
	case "critical":
		score += 80
	case "high":
		score += 60
	case "medium":
		score += 30
	case "low":
		score += 10
	}
	return score
}

type ProjectAssetResumeCandidate struct {
	HypothesisID string
	Dimension    string
	SourceNodeID string
	SourceKind   string
}

const autoResumeCandidatesCTE = `auto_resume_candidates AS (
	SELECT resume_result.project_id,
	       resume_result.asset_id,
	       resume_result.id AS hypothesis_id,
	       resume_result.dimension,
	       resume_result.priority,
	       resume_result.created_at,
	       resume_source.id AS source_node_id,
	       resume_source.kind AS source_kind
	FROM project_test_results AS resume_result
	JOIN project_graph_edges AS resume_edge
	  ON resume_edge.project_id = resume_result.project_id
	 AND resume_edge.dst_id = resume_result.intent_id
	JOIN project_graph_nodes AS resume_source
	  ON resume_source.project_id = resume_edge.project_id
	 AND resume_source.id = resume_edge.src_id
	WHERE resume_result.intent_id <> ''
	  AND resume_result.required = 1
	  AND resume_result.priority >= 90
	  AND TRIM(resume_result.rationale) <> ''
	  AND TRIM(resume_result.expected_evidence) <> ''
	  AND resume_result.status IN ('untested', 'running')
	  AND resume_result.execution_state IN ('open', 'running')
	  AND (resume_source.asset_id = '' OR resume_source.asset_id = resume_result.asset_id)
	  AND (
		(resume_edge.rel = 'spawns'
		 AND resume_source.kind = 'goal'
		 AND resume_source.status = 'open')
		OR
		(resume_edge.rel = 'derived_from'
		 AND resume_source.kind IN ('fact', 'finding')
		 AND LOWER(TRIM(resume_source.status)) NOT IN ('invalid', 'rejected', 'abandoned'))
	  )
)`

func autoResumeCandidateExistsSQL(workAlias string) string {
	workAlias = strings.TrimSpace(workAlias)
	return `EXISTS (
		SELECT 1
		FROM auto_resume_candidates AS resume_candidate
		WHERE resume_candidate.project_id = ` + workAlias + `.project_id
		  AND resume_candidate.asset_id = ` + workAlias + `.asset_id
	)`
}

func autoResumeClaimableSQL(workAlias string) string {
	return `(` + workAlias + `.work_state <> 'needs_followup' OR ` +
		autoResumeCandidateExistsSQL(workAlias) + `)`
}

func assetAuthorizationState(projectScope string, asset Asset) string {
	if !isActionableAssetKind(asset.Kind) {
		return AssetAuthorizationOutOfScope
	}
	if strings.EqualFold(asset.Kind, "source") {
		return AssetAuthorizationAuthorized
	}
	source := NormalizeAssetSource(asset.Source)
	if source == AssetSourceManual {
		return AssetAuthorizationAuthorized
	}
	scope := strings.TrimSpace(projectScope)
	if scope == "" {
		switch source {
		case AssetSourceScope, AssetSourceBatch:
			return AssetAuthorizationAuthorized
		default:
			return AssetAuthorizationDiscovered
		}
	}
	if projectScopeAllowsAsset(scope, asset) {
		return AssetAuthorizationAuthorized
	}
	return AssetAuthorizationDiscovered
}

func assetTestingEligible(projectScope string, asset Asset) bool {
	return coverageAssetEligible(asset) &&
		assetAuthorizationState(projectScope, asset) == AssetAuthorizationAuthorized
}

func projectScopeAllowsAsset(scope string, asset Asset) bool {
	items := ParseProjectScopeAssets(scope)
	if len(items) == 0 {
		return false
	}
	targets := assetScopeTargets(asset)
	for _, item := range items {
		for _, target := range targets {
			if scopeValueAllows(item.Value, target) {
				return true
			}
		}
	}
	return false
}

func assetScopeTargets(asset Asset) []string {
	values := uniqueStrings([]string{
		strings.TrimSpace(asset.NormalizedValue),
		strings.TrimSpace(asset.Value),
	})
	if strings.EqualFold(asset.Kind, "url") {
		if parsed, err := url.Parse(asset.Value); err == nil && parsed.Hostname() != "" {
			values = append(values, parsed.Hostname())
		}
	}
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = normalizeScopeTarget(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func normalizeScopeTarget(value string) string {
	value = strings.ToLower(strings.TrimSpace(strings.Trim(value, "<>")))
	if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
		return strings.ToLower(parsed.Hostname())
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.ToLower(strings.Trim(host, "[]"))
	}
	return strings.Trim(strings.TrimSuffix(value, "."), "[]")
}

func scopeValueAllows(scopeValue string, target string) bool {
	scopeValue = normalizeScopeTarget(scopeValue)
	target = normalizeScopeTarget(target)
	if scopeValue == "" || target == "" {
		return false
	}
	if _, network, err := net.ParseCIDR(scopeValue); err == nil {
		ip := net.ParseIP(target)
		return ip != nil && network.Contains(ip)
	}
	if strings.HasPrefix(scopeValue, "*.") {
		suffix := strings.TrimPrefix(scopeValue, "*")
		return strings.HasSuffix(target, suffix) && len(target) > len(suffix)
	}
	if scopeValue == target {
		return true
	}
	if strings.Contains(scopeValue, ".") {
		return strings.HasSuffix(target, "."+scopeValue)
	}
	return false
}
