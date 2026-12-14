package database

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

const assetRepresentativeSupersededPrefix = "[asset_superseded] "
const assetRepresentativeTransferredMarker = "[representative_transferred]"

func (db *DB) reconcileAssetRepresentativeChangeTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	ownerUserID string,
	fromAssetID string,
	toAssetID string,
	now time.Time,
) error {
	fromAssetID = strings.TrimSpace(fromAssetID)
	toAssetID = strings.TrimSpace(toAssetID)
	if projectID == "" || ownerUserID == "" || fromAssetID == "" ||
		toAssetID == "" || fromAssetID == toAssetID {
		return nil
	}
	reason := assetRepresentativeSupersededPrefix + fromAssetID + " -> " + toAssetID
	movedUnfinished, err := moveRepresentativeHypothesesTx(
		ctx,
		tx,
		projectID,
		fromAssetID,
		toAssetID,
		reason,
		now,
	)
	if err != nil {
		return err
	}
	if err := mergeRepresentativeFactsTx(
		ctx,
		tx,
		projectID,
		fromAssetID,
		toAssetID,
		now,
	); err != nil {
		return err
	}
	for _, statement := range []string{
		`UPDATE vulnerabilities
		 SET asset_id = ?, updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		`UPDATE artifacts
		 SET asset_id = ?, updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
	} {
		if _, err := tx.ExecContext(
			ctx,
			statement,
			toAssetID,
			now.Unix(),
			projectID,
			fromAssetID,
		); err != nil {
			return err
		}
	}
	if err := moveRepresentativeGraphNodesTx(
		ctx,
		tx,
		projectID,
		fromAssetID,
		toAssetID,
		now,
	); err != nil {
		return err
	}
	return updateRepresentativeAssetWorkTx(
		ctx,
		tx,
		projectID,
		ownerUserID,
		fromAssetID,
		toAssetID,
		movedUnfinished,
		now,
	)
}

type representativeHypothesisRow struct {
	ID             string
	CoverageKey    string
	CoverageSpec   string
	Dimension      string
	Technique      string
	AnalysisPhase  string
	Status         string
	ExecutionState string
	OutcomeState   string
	Result         string
	Evidence       string
	EvidenceRefs   string
	Confidence     int
	Priority       int
	Required       bool
}

func moveRepresentativeHypothesesTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	fromAssetID string,
	toAssetID string,
	reason string,
	now time.Time,
) (bool, error) {
	rows, err := tx.QueryContext(
		ctx,
		`SELECT id, coverage_key, coverage_spec, dimension, technique,
		        analysis_phase, status, execution_state, outcome_state,
		        result, evidence, evidence_refs, confidence, priority, required
		 FROM project_test_results
		 WHERE project_id = ? AND asset_id = ?`,
		projectID,
		fromAssetID,
	)
	if err != nil {
		return false, err
	}
	items := make([]representativeHypothesisRow, 0)
	for rows.Next() {
		var item representativeHypothesisRow
		if err := rows.Scan(
			&item.ID,
			&item.CoverageKey,
			&item.CoverageSpec,
			&item.Dimension,
			&item.Technique,
			&item.AnalysisPhase,
			&item.Status,
			&item.ExecutionState,
			&item.OutcomeState,
			&item.Result,
			&item.Evidence,
			&item.EvidenceRefs,
			&item.Confidence,
			&item.Priority,
			&item.Required,
		); err != nil {
			_ = rows.Close()
			return false, err
		}
		items = append(items, item)
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	movedUnfinished := false
	for _, item := range items {
		conflictID, err := representativeHypothesisConflictTx(
			ctx,
			tx,
			projectID,
			toAssetID,
			item,
		)
		if err != nil {
			return false, err
		}
		status := item.Status
		executionState := item.ExecutionState
		outcomeState := item.OutcomeState
		stateReason := ""
		if representativeHypothesisUnfinished(item.Status, item.ExecutionState) {
			status = "paused"
			executionState = ProjectExecutionPaused
			outcomeState = ProjectOutcomeUnknown
			stateReason = reason
			movedUnfinished = true
		}
		coverageKey := item.CoverageKey
		coverageSpec := item.CoverageSpec
		technique := item.Technique
		required := item.Required
		if conflictID != "" {
			if err := mergeRepresentativeHypothesisTx(
				ctx,
				tx,
				conflictID,
				item,
				now,
			); err != nil {
				return false, err
			}
			required = false
			if strings.TrimSpace(coverageKey) != "" {
				coverageKey = "superseded:" + item.ID
				coverageSpec = "{}"
			} else {
				technique += "#superseded:" + item.ID
			}
			if stateReason == "" {
				stateReason = "[asset_merged] " + item.ID + " -> " + conflictID
			}
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE project_test_results
			 SET asset_id = ?, coverage_key = ?, coverage_spec = ?, technique = ?,
			     status = ?, execution_state = ?, outcome_state = ?, state_reason = ?,
			     required = ?, updated_at = ?
			 WHERE project_id = ? AND id = ?`,
			toAssetID,
			coverageKey,
			coverageSpec,
			technique,
			status,
			executionState,
			outcomeState,
			stateReason,
			required,
			now.Unix(),
			projectID,
			item.ID,
		); err != nil {
			return false, err
		}
	}
	return movedUnfinished, nil
}

func representativeHypothesisUnfinished(status, executionState string) bool {
	switch strings.ToLower(strings.TrimSpace(executionState)) {
	case ProjectExecutionOpen, ProjectExecutionRunning, ProjectExecutionPaused:
		return true
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "untested", "running", "paused":
		return true
	default:
		return false
	}
}

func representativeHypothesisConflictTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	toAssetID string,
	item representativeHypothesisRow,
) (string, error) {
	query := `SELECT id FROM project_test_results
	          WHERE project_id = ? AND asset_id = ? AND id <> ?`
	args := []interface{}{projectID, toAssetID, item.ID}
	switch {
	case strings.TrimSpace(item.CoverageKey) != "":
		query += ` AND coverage_key = ?`
		args = append(args, item.CoverageKey)
	case item.AnalysisPhase == "inventory":
		query += ` AND analysis_phase = 'inventory'
		           AND execution_state IN ('open', 'running', 'paused')`
	default:
		query += ` AND coverage_key = '' AND dimension = ? AND technique = ?`
		args = append(args, item.Dimension, item.Technique)
	}
	query += ` LIMIT 1`
	var id string
	err := tx.QueryRowContext(ctx, query, args...).Scan(&id)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return id, err
}

func mergeRepresentativeHypothesisTx(
	ctx context.Context,
	tx *sql.Tx,
	targetID string,
	source representativeHypothesisRow,
	now time.Time,
) error {
	var evidence, evidenceRefs, result string
	var confidence, priority int
	if err := tx.QueryRowContext(
		ctx,
		`SELECT evidence, evidence_refs, result, confidence, priority
		 FROM project_test_results WHERE id = ?`,
		targetID,
	).Scan(&evidence, &evidenceRefs, &result, &confidence, &priority); err != nil {
		return err
	}
	refs := mergeEvidenceRefs(decodeEvidenceRefs(evidenceRefs), decodeEvidenceRefs(source.EvidenceRefs))
	encodedRefs, err := encodeEvidenceRefs(refs)
	if err != nil {
		return err
	}
	if confidence < source.Confidence {
		confidence = source.Confidence
	}
	if priority < source.Priority {
		priority = source.Priority
	}
	_, err = tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET evidence = ?, evidence_refs = ?, result = ?, confidence = ?,
		     priority = ?, updated_at = ?
		 WHERE id = ?`,
		mergeEvidenceText(evidence, source.Evidence),
		encodedRefs,
		mergeEvidenceText(result, source.Result),
		confidence,
		priority,
		now.Unix(),
		targetID,
	)
	return err
}

type representativeFactRow struct {
	ID         string
	Key        string
	Value      string
	Summary    string
	Body       string
	Evidence   string
	Confidence int
	Importance int
	Priority   int
}

func mergeRepresentativeFactsTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	fromAssetID string,
	toAssetID string,
	now time.Time,
) error {
	rows, err := tx.QueryContext(
		ctx,
		`SELECT id, key, value, summary, body, evidence, confidence, importance, priority
		 FROM project_facts WHERE project_id = ? AND asset_id = ?`,
		projectID,
		fromAssetID,
	)
	if err != nil {
		return err
	}
	items := make([]representativeFactRow, 0)
	for rows.Next() {
		var item representativeFactRow
		if err := rows.Scan(
			&item.ID,
			&item.Key,
			&item.Value,
			&item.Summary,
			&item.Body,
			&item.Evidence,
			&item.Confidence,
			&item.Importance,
			&item.Priority,
		); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range items {
		var targetID, targetValue, targetSummary, targetBody, targetEvidence string
		var targetConfidence, targetImportance, targetPriority int
		err := tx.QueryRowContext(
			ctx,
			`SELECT id, value, summary, body, evidence, confidence, importance, priority
			 FROM project_facts
			 WHERE project_id = ? AND asset_id = ? AND key = ?`,
			projectID,
			toAssetID,
			item.Key,
		).Scan(
			&targetID,
			&targetValue,
			&targetSummary,
			&targetBody,
			&targetEvidence,
			&targetConfidence,
			&targetImportance,
			&targetPriority,
		)
		if err == sql.ErrNoRows {
			if _, err := tx.ExecContext(
				ctx,
				`UPDATE project_facts SET asset_id = ?, updated_at = ? WHERE id = ?`,
				toAssetID,
				now.Unix(),
				item.ID,
			); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(targetValue) == "" {
			targetValue = item.Value
		}
		if item.Confidence > targetConfidence {
			targetConfidence = item.Confidence
		}
		if item.Importance > targetImportance {
			targetImportance = item.Importance
		}
		if item.Priority > targetPriority {
			targetPriority = item.Priority
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE project_facts
			 SET value = ?, summary = ?, body = ?, evidence = ?,
			     confidence = ?, importance = ?, priority = ?, updated_at = ?
			 WHERE id = ?`,
			targetValue,
			mergeEvidenceText(targetSummary, item.Summary),
			mergeEvidenceText(targetBody, item.Body),
			mergeEvidenceText(targetEvidence, item.Evidence),
			targetConfidence,
			targetImportance,
			targetPriority,
			now.Unix(),
			targetID,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE project_facts
			 SET asset_id = ?, key = ?, superseded_by = ?, valid_to = ?, updated_at = ?
			 WHERE id = ?`,
			toAssetID,
			item.Key+"#superseded:"+item.ID,
			targetID,
			now.Unix(),
			now.Unix(),
			item.ID,
		); err != nil {
			return err
		}
	}
	return nil
}

func moveRepresentativeGraphNodesTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	fromAssetID string,
	toAssetID string,
	now time.Time,
) error {
	rows, err := tx.QueryContext(
		ctx,
		`SELECT id, kind, title, source_ref_id
		 FROM project_graph_nodes WHERE project_id = ? AND asset_id = ?`,
		projectID,
		fromAssetID,
	)
	if err != nil {
		return err
	}
	type node struct {
		id       string
		kind     string
		title    string
		sourceID string
	}
	items := make([]node, 0)
	for rows.Next() {
		var item node
		if err := rows.Scan(&item.id, &item.kind, &item.title, &item.sourceID); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range items {
		title := item.title
		if strings.TrimSpace(item.sourceID) == "" {
			var conflictID string
			err := tx.QueryRowContext(
				ctx,
				`SELECT id FROM project_graph_nodes
				 WHERE project_id = ? AND kind = ? AND asset_id = ? AND title = ?
				   AND source_ref_id = '' AND id <> ?
				 LIMIT 1`,
				projectID,
				item.kind,
				toAssetID,
				item.title,
				item.id,
			).Scan(&conflictID)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if conflictID != "" {
				shortID := item.id
				if len(shortID) > 8 {
					shortID = shortID[:8]
				}
				title += " [superseded " + shortID + "]"
			}
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE project_graph_nodes
			 SET asset_id = ?, title = ?, updated_at = ? WHERE id = ?`,
			toAssetID,
			title,
			now.Unix(),
			item.id,
		); err != nil {
			return err
		}
	}
	return nil
}

func updateRepresentativeAssetWorkTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	ownerUserID string,
	fromAssetID string,
	toAssetID string,
	movedUnfinished bool,
	now time.Time,
) error {
	type workSnapshot struct {
		State          string
		Priority       int
		Reason         string
		LeaseOwner     string
		ConversationID string
		LeaseUntil     int64
		FocusStartedAt int64
		LastProgressAt int64
	}
	load := func(assetID string) (*workSnapshot, error) {
		var item workSnapshot
		err := tx.QueryRowContext(
			ctx,
			`SELECT work_state, priority, state_reason, lease_owner,
			        lease_conversation_id, lease_until, focus_started_at, last_progress_at
			 FROM project_asset_work WHERE project_id = ? AND asset_id = ?`,
			projectID,
			assetID,
		).Scan(
			&item.State,
			&item.Priority,
			&item.Reason,
			&item.LeaseOwner,
			&item.ConversationID,
			&item.LeaseUntil,
			&item.FocusStartedAt,
			&item.LastProgressAt,
		)
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return &item, err
	}
	fromWork, err := load(fromAssetID)
	if err != nil {
		return err
	}
	if fromWork == nil {
		return nil
	}
	toWork, err := load(toAssetID)
	if err != nil {
		return err
	}
	inheritedState := ""
	switch fromWork.State {
	case AssetWorkActive, AssetWorkTesting, AssetWorkNeedsFollowup:
		inheritedState = fromWork.State
	}
	if inheritedState == "" && movedUnfinished {
		inheritedState = AssetWorkReopened
	}
	nextState := AssetWorkQueued
	nextReason := ""
	nextPriority := fromWork.Priority
	nextLeaseOwner := ""
	nextConversationID := ""
	var nextLeaseUntil, nextFocusStartedAt, nextLastProgressAt int64
	if toWork != nil {
		nextState = toWork.State
		nextReason = toWork.Reason
		if toWork.Priority > nextPriority {
			nextPriority = toWork.Priority
		}
		nextLeaseOwner = toWork.LeaseOwner
		nextConversationID = toWork.ConversationID
		nextLeaseUntil = toWork.LeaseUntil
		nextFocusStartedAt = toWork.FocusStartedAt
		nextLastProgressAt = toWork.LastProgressAt
	}
	if inheritedState != "" {
		nextState = inheritedState
		nextReason = "[asset_superseded] 接管 " + fromAssetID + " 的进行中工作"
		if fromWork.LeaseOwner != "" {
			nextLeaseOwner = fromWork.LeaseOwner
			nextConversationID = fromWork.ConversationID
			nextLeaseUntil = fromWork.LeaseUntil
			nextFocusStartedAt = fromWork.FocusStartedAt
			nextLastProgressAt = fromWork.LastProgressAt
		}
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, priority = ?, state_reason = ?,
		     lease_owner = '', lease_conversation_id = '', lease_until = 0,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		AssetWorkDerived,
		fromWork.Priority,
		assetRepresentativeTransferredMarker+" 重复站点入口，代表资产已切换为 "+toAssetID,
		now.Unix(),
		projectID,
		fromAssetID,
	); err != nil {
		return err
	}
	if toWork == nil {
		_, err = tx.ExecContext(
			ctx,
			`INSERT INTO project_asset_work (
				project_id, owner_user_id, asset_id, authorization_state, work_state,
				priority, state_reason, lease_owner, lease_conversation_id, lease_until,
				last_progress_at, closeout_reason, created_at, updated_at, focus_started_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)`,
			projectID,
			ownerUserID,
			toAssetID,
			AssetAuthorizationAuthorized,
			nextState,
			nextPriority,
			nextReason,
			nextLeaseOwner,
			nextConversationID,
			nextLeaseUntil,
			nextLastProgressAt,
			now.Unix(),
			now.Unix(),
			nextFocusStartedAt,
		)
		return err
	}
	_, err = tx.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET work_state = ?, priority = ?, state_reason = ?,
		     lease_owner = ?, lease_conversation_id = ?, lease_until = ?,
		     last_progress_at = ?, focus_started_at = ?, updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		nextState,
		nextPriority,
		nextReason,
		nextLeaseOwner,
		nextConversationID,
		nextLeaseUntil,
		nextLastProgressAt,
		nextFocusStartedAt,
		now.Unix(),
		projectID,
		toAssetID,
	)
	return err
}

func assetRepresentativeTransferNeeded(work *ProjectAssetWork, wasRepresentative bool) bool {
	if work != nil && strings.Contains(work.StateReason, assetRepresentativeTransferredMarker) {
		return false
	}
	if wasRepresentative {
		return true
	}
	if work == nil {
		return false
	}
	switch work.WorkState {
	case AssetWorkActive, AssetWorkTesting, AssetWorkNeedsFollowup,
		AssetWorkQueued, AssetWorkReopened, AssetWorkDerived:
		return true
	default:
		return false
	}
}
