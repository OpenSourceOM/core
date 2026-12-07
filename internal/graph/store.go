// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() {
	s.pool.Close()
}

// Ping reports whether the database connection pool can reach PostgreSQL.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *Store) UpsertBatch(ctx context.Context, batch Batch) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := upsertBatch(ctx, tx, batch); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Scope is the inventory a scan replaces.
//
// An empty Regions list covers every region of AccountID. Pass the scanned
// region and "" to replace one AWS region plus account-global IAM and S3
// (those nodes are stored with an empty region) without deleting other regions.
// Namespace, when set, limits replacement to Kubernetes nodes in that namespace.
type Scope struct {
	AccountID string
	Regions   []string
	Namespace string
}

// ReplaceInventory upserts batch, then deletes inventory in scopes that the
// batch no longer contains. Finding nodes stay unless their affected resource
// was removed. Rule evaluation removes findings that no longer match.
func (s *Store) ReplaceInventory(ctx context.Context, scopes []Scope, batch Batch) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := upsertBatch(ctx, tx, batch); err != nil {
		return err
	}
	if err := deleteAbsentInventory(ctx, tx, scopes, batch); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func upsertBatch(ctx context.Context, tx pgx.Tx, batch Batch) error {
	for _, node := range batch.Nodes {
		props, err := node.PropertiesJSON()
		if err != nil {
			return err
		}
		// packages and filesystems are written by the workload scan. An API scan
		// that omits a key keeps the value already stored on the node.
		_, err = tx.Exec(ctx, `
			INSERT INTO nodes (id, type, name, provider, region, account_id, properties, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, now())
			ON CONFLICT (id) DO UPDATE SET
				type = EXCLUDED.type,
				name = EXCLUDED.name,
				provider = EXCLUDED.provider,
				region = EXCLUDED.region,
				account_id = EXCLUDED.account_id,
				properties = EXCLUDED.properties
					|| CASE
						WHEN jsonb_exists(EXCLUDED.properties, 'packages')
						  OR NOT jsonb_exists(nodes.properties, 'packages')
						THEN '{}'::jsonb
						ELSE jsonb_build_object('packages', nodes.properties->'packages')
					END
					|| CASE
						WHEN jsonb_exists(EXCLUDED.properties, 'filesystems')
						  OR NOT jsonb_exists(nodes.properties, 'filesystems')
						THEN '{}'::jsonb
						ELSE jsonb_build_object('filesystems', nodes.properties->'filesystems')
					END,
				updated_at = now()
		`, node.ID, node.Type, node.Name, node.Provider, node.Region, node.AccountID, props)
		if err != nil {
			return fmt.Errorf("upsert node %s: %w", node.ID, err)
		}
	}

	for _, edge := range batch.Edges {
		props, err := edge.PropertiesJSON()
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO edges (id, source_id, target_id, type, properties)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (source_id, target_id, type) DO UPDATE SET
				id = EXCLUDED.id,
				properties = EXCLUDED.properties
		`, edge.ID, edge.SourceID, edge.TargetID, edge.Type, props)
		if err != nil {
			return fmt.Errorf("upsert edge %s: %w", edge.ID, err)
		}
	}
	return nil
}

// scopeMatch is true when node n belongs to a scan scope row s.
const scopeMatch = `
s.account_id = n.account_id
AND (s.all_regions OR n.region = s.region)
AND (COALESCE(s.namespace, '') = '' OR COALESCE(n.properties->>'namespace', '') = s.namespace)`

const scopeRows = `
jsonb_to_recordset($1::jsonb) AS s(
	account_id text,
	region text,
	all_regions boolean,
	namespace text
)`

type scopeRecord struct {
	AccountID  string `json:"account_id"`
	Region     string `json:"region"`
	AllRegions bool   `json:"all_regions"`
	Namespace  string `json:"namespace"`
}

func scopeRecords(scopes []Scope) []scopeRecord {
	var records []scopeRecord
	for _, scope := range scopes {
		if scope.AccountID == "" {
			continue
		}
		if len(scope.Regions) == 0 {
			records = append(records, scopeRecord{
				AccountID:  scope.AccountID,
				AllRegions: true,
				Namespace:  scope.Namespace,
			})
			continue
		}
		seen := map[string]bool{}
		for _, region := range scope.Regions {
			if seen[region] {
				continue
			}
			seen[region] = true
			records = append(records, scopeRecord{
				AccountID:  scope.AccountID,
				Region:     region,
				AllRegions: false,
				Namespace:  scope.Namespace,
			})
		}
	}
	return records
}

func deleteAbsentInventory(ctx context.Context, tx pgx.Tx, scopes []Scope, batch Batch) error {
	records := scopeRecords(scopes)
	if len(records) == 0 {
		return nil
	}
	scopeJSON, err := json.Marshal(records)
	if err != nil {
		return err
	}

	keepNodes := make([]string, len(batch.Nodes))
	for i, node := range batch.Nodes {
		keepNodes[i] = node.ID
	}
	sources := make([]string, len(batch.Edges))
	targets := make([]string, len(batch.Edges))
	edgeTypes := make([]string, len(batch.Edges))
	for i, edge := range batch.Edges {
		sources[i] = edge.SourceID
		targets[i] = edge.TargetID
		edgeTypes[i] = edge.Type
	}

	if _, err := tx.Exec(ctx, `
		DELETE FROM nodes n
		WHERE n.type <> $2
		  AND NOT (n.id = ANY($3::text[]))
		  AND COALESCE(n.properties->>'workload_kind', '') <> $4
		  AND EXISTS (
		    SELECT 1 FROM `+scopeRows+`
		    WHERE `+scopeMatch+`
		  )
	`, string(scopeJSON), NodeFinding, keepNodes, WorkloadKindFunction); err != nil {
		return fmt.Errorf("delete absent inventory: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		DELETE FROM edges e
		WHERE e.type <> $2
		  AND NOT EXISTS (
		    SELECT 1
		    FROM unnest($3::text[], $4::text[], $5::text[]) AS b(source_id, target_id, edge_type)
		    WHERE b.source_id = e.source_id
		      AND b.target_id = e.target_id
		      AND b.edge_type = e.type
		  )
		  AND EXISTS (
		    SELECT 1 FROM nodes n
		    WHERE n.id IN (e.source_id, e.target_id)
		      AND n.type <> $6
		      AND n.account_id <> ''
		      AND EXISTS (
		        SELECT 1 FROM `+scopeRows+`
		        WHERE `+scopeMatch+`
		      )
		  )
		  AND NOT EXISTS (
		    SELECT 1 FROM nodes n
		    WHERE n.id IN (e.source_id, e.target_id)
		      AND n.type <> $6
		      AND n.account_id <> ''
		      AND NOT EXISTS (
		        SELECT 1 FROM `+scopeRows+`
		        WHERE `+scopeMatch+`
		      )
		  )
	`, string(scopeJSON), EdgeViolates, sources, targets, edgeTypes, NodeFinding); err != nil {
		return fmt.Errorf("delete absent edges: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		DELETE FROM nodes f
		WHERE f.type = $2
		  AND f.account_id IN (
		    SELECT s.account_id
		    FROM jsonb_to_recordset($1::jsonb) AS s(account_id text)
		  )
		  AND COALESCE(f.properties->>'affected_resource', '') <> ''
		  AND NOT EXISTS (
		    SELECT 1 FROM nodes t
		    WHERE t.id = f.properties->>'affected_resource'
		  )
	`, string(scopeJSON), NodeFinding); err != nil {
		return fmt.Errorf("delete orphan findings: %w", err)
	}
	return nil
}

// ReplaceSecretFindings writes secret findings for one workload and source
// and deletes secret findings for that pair that this read did not return.
// The secret value is not stored. An API scan does not delete these rows.
func (s *Store) ReplaceSecretFindings(ctx context.Context, workloadID, source string, batch Batch) error {
	if workloadID == "" || source == "" {
		return fmt.Errorf("secret findings need a workload and a source")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := upsertBatch(ctx, tx, batch); err != nil {
		return err
	}
	keep := make([]string, len(batch.Nodes))
	for i, node := range batch.Nodes {
		keep[i] = node.ID
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM nodes
		WHERE type = $1
		  AND properties->>'finding_type' = $2
		  AND properties->>'affected_resource' = $3
		  AND properties->>'secret_source' = $4
		  AND NOT (id = ANY($5::text[]))
	`, NodeFinding, FindingTypeSecret, workloadID, source, keep); err != nil {
		return fmt.Errorf("delete stale secret findings: %w", err)
	}
	return tx.Commit(ctx)
}

// DeleteStaleRuleFindings removes CSPM and attack-path findings for ruleID
// whose ids are not in keepIDs. Findings from other rules and from CVE
// enrichment are left alone.
func (s *Store) DeleteStaleRuleFindings(ctx context.Context, ruleID string, keepIDs []string) error {
	if ruleID == "" {
		return nil
	}
	if keepIDs == nil {
		keepIDs = []string{}
	}
	_, err := s.pool.Exec(ctx, `
		DELETE FROM nodes
		WHERE type = $1
		  AND properties->>'finding_type' IN ('cspm', $4)
		  AND properties->>'rule_id' = $2
		  AND NOT (id = ANY($3::text[]))
	`, NodeFinding, ruleID, keepIDs, FindingTypeAttackPath)
	return err
}

// DeleteStaleProwlerFindings removes imported Prowler findings for the given
// accounts whose ids are not in keepIDs. Other finding types stay. An empty
// account list deletes nothing.
func (s *Store) DeleteStaleProwlerFindings(ctx context.Context, accountIDs, keepIDs []string) error {
	if len(accountIDs) == 0 {
		return nil
	}
	if keepIDs == nil {
		keepIDs = []string{}
	}
	_, err := s.pool.Exec(ctx, `
		DELETE FROM nodes
		WHERE type = $1
		  AND properties->>'finding_type' = $2
		  AND account_id = ANY($3::text[])
		  AND NOT (id = ANY($4::text[]))
	`, NodeFinding, FindingTypeProwler, accountIDs, keepIDs)
	return err
}

func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var stats Stats
	stats.ByType = map[string]int{}

	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM nodes`).Scan(&stats.Nodes); err != nil {
		return stats, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM edges`).Scan(&stats.Edges); err != nil {
		return stats, err
	}

	rows, err := s.pool.Query(ctx, `SELECT type, COUNT(*) FROM nodes GROUP BY type ORDER BY type`)
	if err != nil {
		return stats, err
	}
	defer rows.Close()

	for rows.Next() {
		var nodeType string
		var count int
		if err := rows.Scan(&nodeType, &count); err != nil {
			return stats, err
		}
		stats.ByType[nodeType] = count
	}
	return stats, rows.Err()
}

func (s *Store) Pool() *pgxpool.Pool {
	return s.pool
}

// DeleteByAccount removes every node for the given accounts, including findings.
// Scans use ReplaceInventory so a rescan can drop inventory without wiping
// findings that still apply.
func (s *Store) DeleteByAccount(ctx context.Context, accountIDs []string) error {
	if len(accountIDs) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM nodes WHERE account_id = ANY($1)`, accountIDs)
	return err
}

// ReachableFromInternet reports whether nodeID can be reached from the internet
// by following REACHABLE edges only. Identity and data hops use other edge types.
func (s *Store) ReachableFromInternet(ctx context.Context, nodeID string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		WITH RECURSIVE reach AS (
			SELECT e.target_id AS node_id, 1 AS depth, ARRAY[e.source_id, e.target_id] AS seen
			FROM edges e
			WHERE e.source_id = $1 AND e.type = $2

			UNION ALL

			SELECT e.target_id, r.depth + 1, r.seen || e.target_id
			FROM edges e
			INNER JOIN reach r ON e.source_id = r.node_id
			WHERE e.type = $2
			  AND r.depth < 8
			  AND NOT e.target_id = ANY (r.seen)
		)
		SELECT EXISTS (SELECT 1 FROM reach WHERE node_id = $3)
	`, InternetNodeID, EdgeReachable, nodeID).Scan(&exists)
	return exists, err
}

func (s *Store) InternetReachableWorkloadIDs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		WITH RECURSIVE reach AS (
			SELECT e.target_id AS node_id, 1 AS depth, ARRAY[e.source_id, e.target_id] AS seen
			FROM edges e
			WHERE e.source_id = $1 AND e.type = $2

			UNION ALL

			SELECT e.target_id, r.depth + 1, r.seen || e.target_id
			FROM edges e
			INNER JOIN reach r ON e.source_id = r.node_id
			WHERE e.type = $2
			  AND r.depth < 8
			  AND NOT e.target_id = ANY (r.seen)
		)
		SELECT DISTINCT n.id
		FROM reach r
		INNER JOIN nodes n ON n.id = r.node_id
		WHERE n.type = $3
	`, InternetNodeID, EdgeReachable, NodeWorkload)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// MergeWorkloadPackages adds package identifiers on an existing workload.
// Identifiers already stored stay, including ones the added list does not contain.
// A later inventory upsert that omits packages keeps the merged list.
func (s *Store) MergeWorkloadPackages(ctx context.Context, id string, packages []string) error {
	node, err := s.GetNode(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("workload %s is not in the graph", id)
		}
		return err
	}
	if node.Type != NodeWorkload {
		return fmt.Errorf("workload %s is not in the graph", id)
	}
	return s.SetWorkloadPackages(ctx, id, UnionPackages(packageList(node.Properties["packages"]), packages))
}

// SetWorkloadPackages stores package identifiers on an existing workload.
// A later inventory upsert that omits packages keeps this list.
func (s *Store) SetWorkloadPackages(ctx context.Context, id string, packages []string) error {
	if packages == nil {
		packages = []string{}
	}
	raw, err := json.Marshal(packages)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes
		SET properties = jsonb_set(COALESCE(properties, '{}'::jsonb), '{packages}', $2::jsonb, true),
		    updated_at = now()
		WHERE id = $1 AND type = $3
	`, id, string(raw), NodeWorkload)
	if err != nil {
		return fmt.Errorf("set packages on %s: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("workload %s is not in the graph", id)
	}
	return nil
}

// WorkloadFilesystems is a workload and the shared filesystems recorded on it.
type WorkloadFilesystems struct {
	ID   string
	Name string
	Refs []string
}

// MergeWorkloadFilesystems adds shared-filesystem references on an existing workload.
// References already stored stay. A later inventory upsert that omits filesystems
// keeps the merged list.
func (s *Store) MergeWorkloadFilesystems(ctx context.Context, id string, refs []string) error {
	node, err := s.GetNode(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("workload %s is not in the graph", id)
		}
		return err
	}
	if node.Type != NodeWorkload {
		return fmt.Errorf("workload %s is not in the graph", id)
	}
	return s.SetWorkloadFilesystems(ctx, id, UnionPackages(packageList(node.Properties["filesystems"]), refs))
}

// SetWorkloadFilesystems stores shared-filesystem references on an existing workload.
// An empty list clears mounts the root no longer has. A later inventory upsert
// that omits filesystems keeps this list.
func (s *Store) SetWorkloadFilesystems(ctx context.Context, id string, refs []string) error {
	if refs == nil {
		refs = []string{}
	}
	raw, err := json.Marshal(refs)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes
		SET properties = jsonb_set(COALESCE(properties, '{}'::jsonb), '{filesystems}', $2::jsonb, true),
		    updated_at = now()
		WHERE id = $1 AND type = $3
	`, id, string(raw), NodeWorkload)
	if err != nil {
		return fmt.Errorf("set filesystems on %s: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("workload %s is not in the graph", id)
	}
	return nil
}

// ListWorkloadFilesystems returns workloads in account and region that mount
// at least one shared filesystem. A zone stored as the region matches the
// region prefix, so a GCE zone matches its region.
func (s *Store) ListWorkloadFilesystems(ctx context.Context, accountID, region string) ([]WorkloadFilesystems, error) {
	if accountID == "" || region == "" {
		return nil, fmt.Errorf("filesystems need an account and a region")
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, properties->'filesystems'
		FROM nodes
		WHERE type = $1
		  AND account_id = $2
		  AND (lower(region) = lower($3) OR lower(region) LIKE lower($3) || '-%')
		  AND jsonb_typeof(properties->'filesystems') = 'array'
		  AND jsonb_array_length(properties->'filesystems') > 0
		ORDER BY id
	`, NodeWorkload, accountID, region)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkloadFilesystems
	for rows.Next() {
		var item WorkloadFilesystems
		var raw []byte
		if err := rows.Scan(&item.ID, &item.Name, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &item.Refs); err != nil {
			return nil, fmt.Errorf("filesystems on %s: %w", item.ID, err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ReplaceFunctionWorkloads upserts function workloads and deletes other function
// workloads in the same account and region. An API inventory scan does not
// delete these nodes. Findings whose workload was removed are deleted with it.
func (s *Store) ReplaceFunctionWorkloads(ctx context.Context, accountID, region string, nodes []Node) error {
	if accountID == "" || region == "" {
		return fmt.Errorf("function workloads need an account and a region")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := upsertBatch(ctx, tx, Batch{Nodes: nodes}); err != nil {
		return err
	}
	keep := make([]string, len(nodes))
	for i, node := range nodes {
		keep[i] = node.ID
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM nodes n
		WHERE n.account_id = $1
		  AND n.region = $2
		  AND n.type = $3
		  AND COALESCE(n.properties->>'workload_kind', '') = $4
		  AND NOT (n.id = ANY($5::text[]))
	`, accountID, region, NodeWorkload, WorkloadKindFunction, keep); err != nil {
		return fmt.Errorf("delete absent function workloads: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM nodes f
		WHERE f.type = $2
		  AND f.account_id = $1
		  AND COALESCE(f.properties->>'affected_resource', '') <> ''
		  AND NOT EXISTS (
		    SELECT 1 FROM nodes t
		    WHERE t.id = f.properties->>'affected_resource'
		  )
	`, accountID, NodeFinding); err != nil {
		return fmt.Errorf("delete orphan findings: %w", err)
	}
	return tx.Commit(ctx)
}

func (s *Store) GetNode(ctx context.Context, id string) (Node, error) {
	var node Node
	var props []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id, type, name, provider, region, account_id, properties
		FROM nodes WHERE id = $1
	`, id).Scan(&node.ID, &node.Type, &node.Name, &node.Provider, &node.Region, &node.AccountID, &props)
	if err != nil {
		return node, err
	}
	node.Properties = map[string]any{}
	if len(props) > 0 {
		_ = decodeJSON(props, &node.Properties)
	}
	return node, nil
}

func decodeJSON(data []byte, target *map[string]any) error {
	return json.Unmarshal(data, target)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNode(row rowScanner) (Node, error) {
	var node Node
	var props []byte
	if err := row.Scan(&node.ID, &node.Type, &node.Name, &node.Provider, &node.Region, &node.AccountID, &props); err != nil {
		return node, err
	}
	node.Properties = map[string]any{}
	if len(props) > 0 {
		_ = decodeJSON(props, &node.Properties)
	}
	return node, nil
}

func scanNodes(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]Node, error) {
	var nodes []Node
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

func scanEdge(row rowScanner) (Edge, error) {
	var edge Edge
	var props []byte
	if err := row.Scan(&edge.ID, &edge.SourceID, &edge.TargetID, &edge.Type, &props); err != nil {
		return edge, err
	}
	edge.Properties = map[string]any{}
	if len(props) > 0 {
		_ = decodeJSON(props, &edge.Properties)
	}
	return edge, nil
}
