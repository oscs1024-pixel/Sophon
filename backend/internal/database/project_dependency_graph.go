package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var ErrProjectHypothesisDependency = errors.New("project hypothesis dependency invalid")

const (
	ProjectFactDependencyScopeAsset   = "asset"
	ProjectFactDependencyScopeProject = "project"
)

type ProjectFactDependencyRef struct {
	Scope   string
	AssetID string
	FactKey string
}

func ParseProjectFactDependencyRef(raw string) (ProjectFactDependencyRef, error) {
	value := strings.TrimSpace(raw)
	value = strings.TrimSpace(strings.TrimPrefix(value, "fact:"))
	if value == "" {
		return ProjectFactDependencyRef{}, dependencyGraphError("Fact dependency 不能为空")
	}
	if strings.HasPrefix(value, "project:") {
		key := strings.TrimSpace(strings.TrimPrefix(value, "project:"))
		if key == "" {
			return ProjectFactDependencyRef{}, dependencyGraphError("项目级 Fact dependency 缺少 key")
		}
		return ProjectFactDependencyRef{
			Scope:   ProjectFactDependencyScopeProject,
			FactKey: key,
		}, nil
	}
	if strings.HasPrefix(value, "asset:") {
		rest := strings.TrimSpace(strings.TrimPrefix(value, "asset:"))
		index := strings.Index(rest, ":")
		if index <= 0 || index == len(rest)-1 {
			return ProjectFactDependencyRef{}, dependencyGraphError(
				"跨资产 Fact dependency 必须使用 asset:<asset_id>:<fact_key>",
			)
		}
		return ProjectFactDependencyRef{
			Scope:   ProjectFactDependencyScopeAsset,
			AssetID: strings.TrimSpace(rest[:index]),
			FactKey: strings.TrimSpace(rest[index+1:]),
		}, nil
	}
	return ProjectFactDependencyRef{
		Scope:   ProjectFactDependencyScopeAsset,
		FactKey: value,
	}, nil
}

func (ref ProjectFactDependencyRef) WithDefaultAsset(assetID string) ProjectFactDependencyRef {
	ref.AssetID = strings.TrimSpace(ref.AssetID)
	ref.FactKey = strings.TrimSpace(ref.FactKey)
	if ref.Scope == ProjectFactDependencyScopeAsset && ref.AssetID == "" {
		assetID = strings.TrimSpace(assetID)
		if assetID == "" {
			ref.Scope = ProjectFactDependencyScopeProject
		} else {
			ref.AssetID = assetID
		}
	}
	return ref
}

func (ref ProjectFactDependencyRef) String() string {
	switch ref.Scope {
	case ProjectFactDependencyScopeProject:
		return "project:" + strings.TrimSpace(ref.FactKey)
	case ProjectFactDependencyScopeAsset:
		if strings.TrimSpace(ref.AssetID) == "" {
			return strings.TrimSpace(ref.FactKey)
		}
		return "asset:" + strings.TrimSpace(ref.AssetID) + ":" + strings.TrimSpace(ref.FactKey)
	default:
		return strings.TrimSpace(ref.FactKey)
	}
}

func (ref ProjectFactDependencyRef) StringWithDefaultAsset(assetID string) string {
	if ref.Scope == ProjectFactDependencyScopeAsset &&
		strings.TrimSpace(assetID) != "" &&
		ref.AssetID == strings.TrimSpace(assetID) {
		return strings.TrimSpace(ref.FactKey)
	}
	return ref.String()
}

func (ref ProjectFactDependencyRef) identity() string {
	return ref.Scope + "\x00" + strings.TrimSpace(ref.AssetID) + "\x00" +
		strings.ToLower(strings.TrimSpace(ref.FactKey))
}

type ProjectHypothesisDependencyError struct {
	Reason string
}

func (e *ProjectHypothesisDependencyError) Error() string {
	if e == nil || strings.TrimSpace(e.Reason) == "" {
		return ErrProjectHypothesisDependency.Error()
	}
	return e.Reason
}

func (e *ProjectHypothesisDependencyError) Unwrap() error {
	return ErrProjectHypothesisDependency
}

type dependencyGraphTask struct {
	ID       string
	AssetID  string
	Requires []ProjectFactDependencyRef
	Produces []ProjectFactDependencyRef
}

// validateProjectHypothesisDependenciesTx enforces the producer DAG inside the
// same transaction that writes the hypothesis. Dependency references are
// explicitly project-scoped or asset-scoped and always stay inside one project.
func validateProjectHypothesisDependenciesTx(
	ctx context.Context,
	tx *sql.Tx,
	result ProjectTestResult,
) error {
	assetID := strings.TrimSpace(result.AssetID)
	incoming := dependencyGraphTask{
		ID:      firstDatabaseValue(strings.TrimSpace(result.ID), "__incoming__"),
		AssetID: assetID,
	}
	var err error
	incoming.Requires, err = dependencyGraphRefs(result.Requires, assetID)
	if err != nil {
		return err
	}
	incoming.Produces, err = dependencyGraphRefs(result.Produces, assetID)
	if err != nil {
		return err
	}
	if len(incoming.Requires) == 0 && len(incoming.Produces) == 0 {
		return nil
	}
	for _, ref := range incoming.Produces {
		if ref.Scope == ProjectFactDependencyScopeAsset && ref.AssetID != assetID {
			return dependencyGraphError(
				"produces 只能声明当前任务资产的事实：%s",
				ref.String(),
			)
		}
	}
	for _, ref := range append(append([]ProjectFactDependencyRef(nil), incoming.Requires...), incoming.Produces...) {
		if ref.Scope != ProjectFactDependencyScopeAsset {
			continue
		}
		exists, err := projectAssetExistsTx(ctx, tx, result.ProjectID, ref.AssetID)
		if err != nil {
			return err
		}
		if !exists {
			return dependencyGraphError(
				"Fact dependency 引用了不属于当前项目的资产 %s",
				ref.AssetID,
			)
		}
	}
	produces := map[string]bool{}
	for _, ref := range incoming.Produces {
		if produces[ref.identity()] {
			return dependencyGraphError("produces 中 Fact dependency 重复: %s", ref.String())
		}
		produces[ref.identity()] = true
	}
	requires := map[string]bool{}
	for _, ref := range incoming.Requires {
		if requires[ref.identity()] {
			return dependencyGraphError("requires 中 Fact dependency 重复: %s", ref.String())
		}
		if produces[ref.identity()] {
			return dependencyGraphError(
				"禁止自依赖：Fact dependency %s 同时出现在 requires 和 produces",
				ref.String(),
			)
		}
		requires[ref.identity()] = true
	}

	rows, err := tx.QueryContext(
		ctx,
		`SELECT id, asset_id, requires_json, produces_json
		 FROM project_test_results
		 WHERE project_id = ?
		   AND (requires_json NOT IN ('', '[]') OR produces_json NOT IN ('', '[]'))`,
		strings.TrimSpace(result.ProjectID),
	)
	if err != nil {
		return err
	}
	tasks := []dependencyGraphTask{incoming}
	for rows.Next() {
		var item dependencyGraphTask
		var requiresJSON, producesJSON string
		if err := rows.Scan(&item.ID, &item.AssetID, &requiresJSON, &producesJSON); err != nil {
			_ = rows.Close()
			return err
		}
		item.Requires, err = dependencyGraphRefs(decodeEvidenceRefs(requiresJSON), item.AssetID)
		if err != nil {
			_ = rows.Close()
			return err
		}
		item.Produces, err = dependencyGraphRefs(decodeEvidenceRefs(producesJSON), item.AssetID)
		if err != nil {
			_ = rows.Close()
			return err
		}
		tasks = append(tasks, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	producers := map[string][]string{}
	for _, task := range tasks {
		for _, ref := range task.Produces {
			producers[ref.identity()] = append(producers[ref.identity()], task.ID)
		}
	}
	for _, ref := range incoming.Produces {
		for _, producerID := range producers[ref.identity()] {
			if producerID != incoming.ID {
				return dependencyGraphError(
					"Fact dependency %s 已有生产者 %s；同一作用域只允许一个生产任务，请复用原 Hypothesis",
					ref.String(),
					producerID,
				)
			}
		}
	}
	for _, ref := range incoming.Requires {
		if len(producers[ref.identity()]) == 0 {
			return dependencyGraphError("requires 中的 Fact dependency %s 没有生产任务", ref.String())
		}
	}

	adjacency := map[string][]string{}
	for _, task := range tasks {
		for _, ref := range task.Requires {
			for _, producerID := range producers[ref.identity()] {
				adjacency[producerID] = append(adjacency[producerID], task.ID)
			}
		}
	}
	visiting := map[string]bool{}
	visited := map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if visiting[id] {
			return dependencyGraphError("requires/produces 形成循环依赖，涉及 Hypothesis %s", id)
		}
		if visited[id] {
			return nil
		}
		visiting[id] = true
		for _, next := range adjacency[id] {
			if err := visit(next); err != nil {
				return err
			}
		}
		visiting[id] = false
		visited[id] = true
		return nil
	}
	for _, task := range tasks {
		if err := visit(task.ID); err != nil {
			return err
		}
	}
	return nil
}

func dependencyGraphKeys(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		ref, err := ParseProjectFactDependencyRef(value)
		if err == nil {
			result = append(result, ref.String())
		}
	}
	return result
}

func dependencyGraphRefs(
	values []string,
	assetID string,
) ([]ProjectFactDependencyRef, error) {
	result := make([]ProjectFactDependencyRef, 0, len(values))
	for _, value := range values {
		ref, err := ParseProjectFactDependencyRef(value)
		if err != nil {
			return nil, err
		}
		result = append(result, ref.WithDefaultAsset(assetID))
	}
	return result, nil
}

func dependencyGraphError(format string, args ...interface{}) error {
	return &ProjectHypothesisDependencyError{Reason: fmt.Sprintf(format, args...)}
}

func projectAssetExistsTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	assetID string,
) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(
		ctx,
		`SELECT EXISTS (
		   SELECT 1 FROM assets WHERE project_id = ? AND id = ?
		 )`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	).Scan(&exists)
	return exists, err
}

func firstDatabaseValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
