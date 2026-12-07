// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package prowler

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/OpenSourceOM/core/internal/graph"
	"github.com/OpenSourceOM/core/internal/rules"
	"github.com/jackc/pgx/v5"
)

// Summary is the count om import prowler prints.
type Summary struct {
	Attached           int
	OnPath             int
	SkippedPass        int
	SkippedManual      int
	SkippedOther       int
	SkippedProvider    int
	SkippedNoCheck     int
	Unmatched          int
	UnmatchedByService map[string]int
}

func (s Summary) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Attached %d Prowler findings (%d on a path to a datastore).\n", s.Attached, s.OnPath)
	fmt.Fprintf(&b, "Skipped %d PASS, %d MANUAL.\n", s.SkippedPass, s.SkippedManual)
	if s.SkippedOther > 0 {
		fmt.Fprintf(&b, "Skipped %d findings with another status.\n", s.SkippedOther)
	}
	if s.SkippedProvider > 0 {
		fmt.Fprintf(&b, "Skipped %d findings from other providers.\n", s.SkippedProvider)
	}
	if s.SkippedNoCheck > 0 {
		fmt.Fprintf(&b, "Skipped %d FAIL findings with no check id.\n", s.SkippedNoCheck)
	}
	if s.Unmatched > 0 {
		fmt.Fprintf(&b, "Skipped %d FAIL findings with no matching node (%s).\n", s.Unmatched, unmatchedDetail(s.UnmatchedByService))
	}
	return b.String()
}

func unmatchedDetail(counts map[string]int) string {
	type pair struct {
		name  string
		count int
	}
	pairs := make([]pair, 0, len(counts))
	for name, count := range counts {
		pairs = append(pairs, pair{name, count})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].count != pairs[j].count {
			return pairs[i].count > pairs[j].count
		}
		return pairs[i].name < pairs[j].name
	})
	if len(pairs) > 8 {
		pairs = pairs[:8]
	}
	parts := make([]string, len(pairs))
	for i, pair := range pairs {
		parts[i] = fmt.Sprintf("%s %d", pair.name, pair.count)
	}
	detail := strings.Join(parts, ", ")
	if len(counts) > 8 {
		detail += ", ..."
	}
	return detail
}

// baseScore maps a Prowler severity onto the same band native rules use, so a
// path boost can move a High finding above an isolated Critical.
func baseScore(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 70
	case "high":
		return 50
	case "medium":
		return 40
	case "low":
		return 20
	default:
		return 5
	}
}

// Import reads Prowler JSON-OCSF files and upserts FAIL findings onto nodes
// already in the graph. It does not replace inventory. A parse error writes
// nothing. After a successful upsert, Prowler findings for accounts mentioned
// in the files are deleted when their ids are not in the files.
func Import(ctx context.Context, store *graph.Store, paths []string) (Summary, error) {
	var files []parsedFile
	for _, path := range paths {
		parsed, err := parseFile(path)
		if err != nil {
			return Summary{}, err
		}
		files = append(files, parsed)
	}
	return apply(ctx, store, files)
}

func apply(ctx context.Context, store *graph.Store, files []parsedFile) (Summary, error) {
	var summary Summary
	summary.UnmatchedByService = map[string]int{}
	accounts := map[string]struct{}{}
	var fails []failRecord
	for _, file := range files {
		summary.SkippedPass += file.SkippedPass
		summary.SkippedManual += file.SkippedManual
		summary.SkippedOther += file.SkippedOther
		summary.SkippedProvider += file.SkippedProvider
		summary.SkippedNoCheck += file.SkippedNoCheck
		fails = append(fails, file.Fails...)
		for _, account := range file.Accounts {
			accounts[account] = struct{}{}
		}
	}

	placed := map[string]placement{}
	pending := map[string]written{}
	for _, fail := range fails {
		if fail.NodeID == "" {
			summary.Unmatched++
			summary.UnmatchedByService[fail.Service]++
			continue
		}
		place, err := lookup(ctx, store, placed, fail.NodeID)
		if err != nil {
			return Summary{}, err
		}
		if !place.found {
			summary.Unmatched++
			summary.UnmatchedByService[fail.Service]++
			continue
		}
		findingID := fmt.Sprintf("finding:prowler:%s:%s", fail.CheckID, place.node.ID)
		score := place.gctx.ScoreBoost(baseScore(fail.Severity))
		description := fail.Desc
		if reason := place.gctx.RankReason(); reason != "" {
			if description != "" {
				description += " "
			}
			description += reason
		}
		pending[findingID] = written{
			onPath: place.gctx.PathToDatastore,
			node: graph.Node{
				ID:        findingID,
				Type:      graph.NodeFinding,
				Name:      fail.Title,
				Provider:  place.node.Provider,
				Region:    place.node.Region,
				AccountID: place.node.AccountID,
				Properties: graph.MustProperties(map[string]any{
					"finding_type":      graph.FindingTypeProwler,
					"source":            "prowler",
					"check_id":          fail.CheckID,
					"rule_id":           "prowler:" + fail.CheckID,
					"title":             fail.Title,
					"description":       description,
					"severity":          rules.SeverityFromScore(score),
					"prowler_severity":  fail.Severity,
					"normalized_score":  score,
					"graph_context":     place.gctx,
					"affected_resource": place.node.ID,
				}),
			},
			edge: graph.Edge{
				ID:       fmt.Sprintf("%s|%s|%s", findingID, place.node.ID, graph.EdgeViolates),
				SourceID: findingID,
				TargetID: place.node.ID,
				Type:     graph.EdgeViolates,
			},
		}
		if place.node.AccountID != "" {
			accounts[place.node.AccountID] = struct{}{}
		}
	}

	ids := make([]string, 0, len(pending))
	for id := range pending {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	batch := graph.Batch{}
	for _, id := range ids {
		row := pending[id]
		batch.Nodes = append(batch.Nodes, row.node)
		batch.Edges = append(batch.Edges, row.edge)
		summary.Attached++
		if row.onPath {
			summary.OnPath++
		}
	}

	if len(batch.Nodes) > 0 {
		if err := store.UpsertBatch(ctx, batch); err != nil {
			return Summary{}, err
		}
	}
	accountIDs := make([]string, 0, len(accounts))
	for account := range accounts {
		accountIDs = append(accountIDs, account)
	}
	sort.Strings(accountIDs)
	keepIDs := append([]string(nil), ids...)
	if err := store.DeleteStaleProwlerFindings(ctx, accountIDs, keepIDs); err != nil {
		return Summary{}, err
	}
	return summary, nil
}

type written struct {
	node   graph.Node
	edge   graph.Edge
	onPath bool
}

type placement struct {
	found bool
	node  graph.Node
	gctx  rules.GraphContext
}

func lookup(ctx context.Context, store *graph.Store, cache map[string]placement, nodeID string) (placement, error) {
	if place, ok := cache[nodeID]; ok {
		return place, nil
	}
	node, err := store.GetNode(ctx, nodeID)
	if errors.Is(err, pgx.ErrNoRows) {
		cache[nodeID] = placement{}
		return placement{}, nil
	}
	if err != nil {
		return placement{}, err
	}
	internet, err := store.ReachableFromInternet(ctx, nodeID)
	if err != nil {
		return placement{}, err
	}
	onPath, err := store.OnInternetDatastorePath(ctx, nodeID)
	if err != nil {
		return placement{}, err
	}
	admin, err := adminTouches(ctx, store, nodeID)
	if err != nil {
		return placement{}, err
	}
	place := placement{
		found: true,
		node:  node,
		gctx: rules.GraphContext{
			InternetReachable: internet,
			PathToDatastore:   onPath,
			AdminCanAccess:    admin,
		},
	}
	cache[nodeID] = place
	return place, nil
}

func adminTouches(ctx context.Context, store *graph.Store, nodeID string) (bool, error) {
	var exists bool
	err := store.Pool().QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM nodes n
			WHERE n.id = $1 AND n.type = $2 AND n.properties->>'admin_access' = 'true'
			UNION ALL
			SELECT 1 FROM edges e
			INNER JOIN nodes i ON i.id = e.source_id AND i.type = $2 AND i.properties->>'admin_access' = 'true'
			WHERE e.target_id = $1 AND e.type = $3
			UNION ALL
			SELECT 1 FROM edges e
			INNER JOIN nodes i ON i.id = e.target_id AND i.type = $2 AND i.properties->>'admin_access' = 'true'
			WHERE e.source_id = $1 AND e.type = $4
		)
	`, nodeID, graph.NodeIdentity, graph.EdgeCanAccess, graph.EdgeAssumes).Scan(&exists)
	return exists, err
}
