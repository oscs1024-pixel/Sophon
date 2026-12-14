package database

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"time"
)

// GraphSyncResult 汇总一次攻击路径补全的变更数量。
type GraphSyncResult struct {
	CreatedNodes int `json:"createdNodes"`
	UpdatedNodes int `json:"updatedNodes"`
	CreatedEdges int `json:"createdEdges"`
}

const (
	maxGraphNodeTitleRun           = 200
	maxMaterializedFactsPerAsset   = 3
	maxMaterializedFactsPerProject = 200
)

// SyncProjectGraph 为项目补齐攻击路径骨架并回填既有事实/漏洞（幂等，可重复调用）：
//   - 起点（begin）+ 项目目标（goal）节点与 begin→goal 连线
//   - project_facts 回填为 fact 节点
//   - vulnerabilities 回填为 finding 节点
//   - 为 intent/fact/finding/hint 节点补入边（优先意图→目标→起点）
func (db *DB) SyncProjectGraph(ctx context.Context, project Project) (GraphSyncResult, error) {
	result := GraphSyncResult{}
	existingNodes, err := db.ListProjectGraphNodes(ctx, project.ID)
	if err != nil {
		return result, err
	}
	existingEdges, err := db.ListProjectGraphEdges(ctx, project.ID)
	if err != nil {
		return result, err
	}

	allNodes := make([]*GraphNode, 0, len(existingNodes))
	byKey := make(map[string]*GraphNode, len(existingNodes))
	for index := range existingNodes {
		node := existingNodes[index]
		allNodes = append(allNodes, &node)
		byKey[graphNodeKey(node.Kind, node.Title, node.SourceRefID, node.AssetID)] = &node
	}
	edgeSet := make(map[string]bool, len(existingEdges))
	incomingEdges := make(map[string]bool, len(existingEdges))
	for _, edge := range existingEdges {
		edgeSet[graphEdgeKey(edge.SrcID, edge.DstID, edge.Rel)] = true
		incomingEdges[graphIncomingEdgeKey(edge.DstID, edge.Rel)] = true
	}
	now := time.Now().UTC()
	changedNodes := make(map[string]*GraphNode)
	newNodeIDs := make(map[string]bool)
	newEdges := make([]GraphEdge, 0)

	ensureNodeWithSource := func(
		kind string,
		title string,
		detail string,
		status string,
		severity string,
		assetID string,
		confidence int,
		sourceRefID string,
		source string,
	) (*GraphNode, error) {
		title = strings.TrimSpace(title)
		if title == "" {
			return nil, nil
		}
		key := graphNodeKey(kind, title, sourceRefID, assetID)
		existing, ok := byKey[key]
		if !ok && assetID != "" {
			legacyKey := graphNodeKey(kind, title, sourceRefID, "")
			if legacy, legacyOK := byKey[legacyKey]; legacyOK && legacy.AssetID == "" {
				existing = legacy
				ok = true
				delete(byKey, legacyKey)
				byKey[key] = legacy
			}
		}
		if ok {
			changed := false
			if detail != "" && existing.Detail != detail {
				existing.Detail = detail
				changed = true
			}
			if status != "" && existing.Status != status {
				existing.Status = status
				changed = true
			}
			if severity != "" && existing.Severity != severity {
				existing.Severity = severity
				changed = true
			}
			if assetID != "" && existing.AssetID != assetID {
				existing.AssetID = assetID
				changed = true
			}
			if confidence > 0 && existing.Confidence != confidence {
				existing.Confidence = confidence
				changed = true
			}
			if changed {
				existing.UpdatedAt = now
				changedNodes[existing.ID] = existing
			}
			return existing, nil
		}
		if source == "" {
			source = "auto-sync"
		}
		if source == "auto-sync" && sourceRefID != "" {
			source = "vulnerability"
		}
		node := &GraphNode{
			ID:          newID(),
			ProjectID:   project.ID,
			Kind:        kind,
			Title:       title,
			Detail:      detail,
			Status:      status,
			Confidence:  confidence,
			Severity:    severity,
			AssetID:     assetID,
			Source:      source,
			SourceRefID: sourceRefID,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		byKey[key] = node
		allNodes = append(allNodes, node)
		changedNodes[node.ID] = node
		newNodeIDs[node.ID] = true
		return node, nil
	}
	ensureNode := func(
		kind string,
		title string,
		detail string,
		status string,
		severity string,
		assetID string,
		confidence int,
		sourceRefID string,
	) (*GraphNode, error) {
		return ensureNodeWithSource(
			kind,
			title,
			detail,
			status,
			severity,
			assetID,
			confidence,
			sourceRefID,
			"",
		)
	}

	latestOfKind := func(assetID string, kinds ...string) *GraphNode {
		want := make(map[string]bool, len(kinds))
		for _, kind := range kinds {
			want[kind] = true
		}
		var latest *GraphNode
		for _, node := range allNodes {
			if !want[node.Kind] {
				continue
			}
			if assetID != "" && node.AssetID != "" && node.AssetID != assetID {
				continue
			}
			if latest == nil || node.CreatedAt.After(latest.CreatedAt) ||
				(node.CreatedAt.Equal(latest.CreatedAt) && node.ID > latest.ID) {
				latest = node
			}
		}
		return latest
	}

	ensureEdge := func(src, dst *GraphNode, rel string) error {
		if src == nil || dst == nil || src.ID == "" || dst.ID == "" || src.ID == dst.ID {
			return nil
		}
		key := graphEdgeKey(src.ID, dst.ID, rel)
		if edgeSet[key] {
			return nil
		}
		edge := GraphEdge{
			ID:        newID(),
			ProjectID: project.ID,
			SrcID:     src.ID,
			DstID:     dst.ID,
			Rel:       rel,
			CreatedAt: now,
		}
		newEdges = append(newEdges, edge)
		edgeSet[key] = true
		incomingEdges[graphIncomingEdgeKey(dst.ID, rel)] = true
		return nil
	}

	begin, err := ensureNode("begin", "外部攻击者", strings.TrimSpace(project.Scope), "open", "", "", 90, "")
	if err != nil {
		return result, err
	}
	brief := ParseProjectBrief(project.Goals)
	for _, title := range brief.Goals {
		goal, err := ensureNode("goal", title, "", "open", "", "", 80, "")
		if err != nil {
			return result, err
		}
		if err := ensureEdge(begin, goal, "aims"); err != nil {
			return result, err
		}
	}
	constraintRefs := make(map[string]bool, len(brief.Constraints))
	for _, constraint := range brief.Constraints {
		sourceRefID := ProjectConstraintRef(constraint)
		constraintRefs[sourceRefID] = true
		constraintNode, err := ensureNodeWithSource(
			"fact",
			"安全约束",
			constraint,
			"confirmed",
			"",
			"",
			100,
			sourceRefID,
			"project-constraint",
		)
		if err != nil {
			return result, err
		}
		if err := ensureEdge(begin, constraintNode, "blocks"); err != nil {
			return result, err
		}
	}
	for _, node := range existingNodes {
		if node.Source != "project-constraint" || constraintRefs[node.SourceRefID] || node.Status == "dismissed" {
			continue
		}
		node.Status = "dismissed"
		node.UpdatedAt = now
		changedNodes[node.ID] = &node
	}

	facts, err := db.ListProjectFacts(ctx, project.ID)
	if err != nil {
		return result, err
	}
	for _, fact := range projectFactsForGraph(facts) {
		detail := strings.TrimSpace(fact.Body)
		if detail == "" {
			detail = strings.TrimSpace(fact.Summary)
		}
		if detail == "" {
			detail = fact.Value
		}
		if _, err := ensureNode(
			"fact",
			fact.Key,
			detail,
			"confirmed",
			"",
			fact.AssetID,
			fact.Confidence,
			fact.ID,
		); err != nil {
			return result, err
		}
	}

	vulnerabilities, _, err := db.ListVulnerabilitiesFiltered(ctx, VulnerabilityFilter{
		OwnerUserID: project.OwnerUserID,
		ProjectID:   project.ID,
		Limit:       1000,
	})
	if err != nil {
		return result, err
	}
	for _, item := range vulnerabilities {
		if _, err := ensureNode(
			"finding",
			item.Title,
			item.Description,
			graphFindingStatus(item.Status),
			item.Severity,
			item.AssetID,
			90,
			item.ID,
		); err != nil {
			return result, err
		}
	}

	// 事实和漏洞只保留显式写入的因果边；没有来源时保持独立，
	// 不能把“最近一个意图”误当成实际产出者。
	for _, node := range allNodes {
		var rel string
		var anchor *GraphNode
		switch node.Kind {
		case "intent":
			rel, anchor = "plans", latestOfKind(node.AssetID, "goal")
		case "fact":
			continue
		case "finding":
			continue
		case "hint":
			if incomingEdges[graphIncomingEdgeKey(node.ID, "hints")] {
				continue
			}
			rel, anchor = "hints", latestOfKind(node.AssetID, "goal")
		default:
			continue
		}
		if anchor == nil {
			anchor = begin
		}
		if err := ensureEdge(anchor, node, rel); err != nil {
			return result, err
		}
	}

	if len(changedNodes) == 0 && len(newEdges) == 0 {
		if _, err := db.expireDerivedProjectIntents(ctx, project.ID, now); err != nil {
			return result, err
		}
		return result, nil
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'stopped',
			detail = CASE
				WHEN TRIM(detail) = '' THEN '系统派生意图超过 7 天未推进，已自动停止。'
				ELSE detail || char(10) || '系统派生意图超过 7 天未推进，已自动停止。'
			END,
			updated_at = ?
		 WHERE project_id = ?
		   AND kind = 'intent'
		   AND source IN ('blocked-follow-up', 'finding-follow-up')
		   AND status IN ('open', 'capacity_blocked')
		   AND created_at < ?`,
		now.UTC().Unix(),
		project.ID,
		now.Add(-derivedIntentTTL).UTC().Unix(),
	); err != nil {
		return result, err
	}

	nodeIDs := make([]string, 0, len(changedNodes))
	for id := range changedNodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)
	actualIDs := make(map[string]string, len(nodeIDs))
	for _, id := range nodeIDs {
		node := changedNodes[id]
		if newNodeIDs[id] {
			saved, err := upsertProjectGraphNodeTx(ctx, tx, *node)
			if err != nil {
				return result, err
			}
			actualIDs[id] = saved.ID
			if saved.ID == id {
				result.CreatedNodes++
			}
			continue
		}
		if err := updateProjectGraphNodeTx(ctx, tx, *node); err != nil {
			return result, err
		}
		actualIDs[id] = node.ID
		result.UpdatedNodes++
	}
	for _, edge := range newEdges {
		srcID := actualIDs[edge.SrcID]
		if srcID == "" {
			srcID = edge.SrcID
		}
		dstID := actualIDs[edge.DstID]
		if dstID == "" {
			dstID = edge.DstID
		}
		execResult, err := tx.ExecContext(
			ctx,
			`INSERT INTO project_graph_edges (id, project_id, src_id, dst_id, rel, created_at)
			 VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT(project_id, src_id, dst_id, rel) DO NOTHING`,
			edge.ID,
			edge.ProjectID,
			srcID,
			dstID,
			edge.Rel,
			edge.CreatedAt.Unix(),
		)
		if err != nil {
			return result, err
		}
		affected, err := execResult.RowsAffected()
		if err != nil {
			return result, err
		}
		result.CreatedEdges += int(affected)
	}
	if err := tx.Commit(); err != nil {
		return result, err
	}
	return result, nil
}

func updateProjectGraphNodeTx(ctx context.Context, tx *sql.Tx, item GraphNode) error {
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET kind = ?, title = ?, detail = ?, status = ?, confidence = ?,
			severity = ?, asset_id = ?, pos_x = ?, pos_y = ?, updated_at = ?
		 WHERE id = ? AND project_id = ?`,
		item.Kind,
		item.Title,
		item.Detail,
		item.Status,
		item.Confidence,
		item.Severity,
		item.AssetID,
		item.PosX,
		item.PosY,
		item.UpdatedAt.Unix(),
		item.ID,
		item.ProjectID,
	)
	return requireAffected(result, err)
}

// pruneProjectGraphSingleEdges 让 intent/fact/finding/hint 各自只保留一条
// 来自当前锚点的关系边，避免历史同步不断追加导致边数无限增长。
func (db *DB) pruneProjectGraphSingleEdges(ctx context.Context, projectID string) error {
	_, err := db.ExecContext(
		ctx,
		`DELETE FROM project_graph_edges
		 WHERE project_id = ?
		   AND rel IN ('plans', 'yields', 'proves', 'hints')
		   AND rowid NOT IN (
			SELECT MAX(rowid) FROM project_graph_edges
			WHERE project_id = ?
			  AND rel IN ('plans', 'yields', 'proves', 'hints')
			GROUP BY rel, dst_id
		   )`,
		projectID,
		projectID,
	)
	return err
}

// projectFactsForGraph 只把高价值事实物化到攻击路径：
// 固定事实、chain/exploit/poc 上下文、显式关联意图或漏洞的事实优先保留，
// 剩余预算再按资产补充普通事实。其余事实保留在黑板索引中。
func projectFactsForGraph(facts []ProjectFact) []ProjectFact {
	sortFacts := func(items []ProjectFact) {
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Priority != items[j].Priority {
				return items[i].Priority > items[j].Priority
			}
			if items[i].Confidence != items[j].Confidence {
				return items[i].Confidence > items[j].Confidence
			}
			if !items[i].UpdatedAt.Equal(items[j].UpdatedAt) {
				return items[i].UpdatedAt.After(items[j].UpdatedAt)
			}
			return items[i].ID < items[j].ID
		})
	}
	highValue := make([]ProjectFact, 0, len(facts))
	grouped := make(map[string][]ProjectFact)
	for _, fact := range facts {
		if factMaterializationValue(fact) {
			highValue = append(highValue, fact)
			continue
		}
		key := strings.TrimSpace(fact.AssetID)
		grouped[key] = append(grouped[key], fact)
	}
	sortFacts(highValue)
	ordinary := make([]ProjectFact, 0, len(facts)-len(highValue))
	for _, items := range grouped {
		sortFacts(items)
		limit := maxMaterializedFactsPerAsset
		if len(items) < limit {
			limit = len(items)
		}
		ordinary = append(ordinary, items[:limit]...)
	}
	sortFacts(ordinary)
	result := make([]ProjectFact, 0, min(
		maxMaterializedFactsPerProject,
		len(highValue)+len(ordinary),
	))
	for _, fact := range highValue {
		if len(result) >= maxMaterializedFactsPerProject {
			return result
		}
		result = append(result, fact)
	}
	for _, fact := range ordinary {
		if len(result) >= maxMaterializedFactsPerProject {
			break
		}
		result = append(result, fact)
	}
	return result
}

func factMaterializationValue(fact ProjectFact) bool {
	return fact.Pinned ||
		(fact.SubjectType == "audit_cell" && fact.ObjectKey == "tested") ||
		hasFactKeyPrefix(fact.Key, "chain/", "exploit/", "poc/", "finding/") ||
		strings.Contains(strings.ToLower(fact.Relation), "intent:") ||
		strings.Contains(strings.ToLower(fact.Relation), "finding:")
}

func hasFactKeyPrefix(key string, prefixes ...string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, prefix := range prefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

func graphNodeKey(kind, title, sourceRefID, assetID string) string {
	identity := "title:" + strings.TrimSpace(title)
	if sourceRefID = strings.TrimSpace(sourceRefID); sourceRefID != "" {
		identity = "ref:" + sourceRefID
		return strings.ToLower(strings.TrimSpace(kind)) + "\x00" + identity
	}
	return strings.ToLower(strings.TrimSpace(kind)) + "\x00" + identity + "\x00asset:" + strings.TrimSpace(assetID)
}

// graphFindingStatus 把漏洞状态映射为攻击路径 finding 节点状态；未知状态按未确认处理。
func graphFindingStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open":
		return "open"
	case "pending_review":
		return "open"
	case "confirmed":
		return "confirmed"
	case "fixed", "ignored", "false_positive":
		return "dismissed"
	default:
		return "open"
	}
}

func graphEdgeKey(srcID, dstID, rel string) string {
	return srcID + "\x00" + dstID + "\x00" + rel
}

func graphIncomingEdgeKey(dstID, rel string) string {
	return dstID + "\x00" + rel
}

func hasIncomingGraphEdge(edgeSet map[string]bool, dstID string, rel string) bool {
	suffix := "\x00" + dstID + "\x00" + rel
	for key := range edgeSet {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}

func containsGraphNode(nodes []*GraphNode, id string) bool {
	for _, node := range nodes {
		if node != nil && node.ID == id {
			return true
		}
	}
	return false
}
