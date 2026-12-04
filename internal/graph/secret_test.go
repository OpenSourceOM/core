// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package graph_test

import (
	"context"
	"testing"

	"github.com/OpenSourceOM/core/internal/graph"
	"github.com/OpenSourceOM/core/internal/workload"
)

func TestReplaceSecretFindingsDropsStaleAndKeepsValueOut(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)
	const workloadID = "aws:111122223333:us-east-1:workload:web"
	node := graph.Node{
		ID: workloadID, Type: graph.NodeWorkload, Name: "web",
		Provider: "aws", Region: "us-east-1", AccountID: "111122223333",
	}
	if err := store.UpsertBatch(ctx, graph.Batch{Nodes: []graph.Node{node}}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	first := workload.SecretBatch(node, workload.SecretSourceVolume, []workload.Secret{
		{Kind: workload.SecretPrivateKey, Path: "old.pem"},
		{Kind: workload.SecretAWSAccessKey, Path: "creds.env"},
	})
	if err := store.ReplaceSecretFindings(ctx, workloadID, workload.SecretSourceVolume, first); err != nil {
		t.Fatalf("replace: %v", err)
	}
	second := workload.SecretBatch(node, workload.SecretSourceVolume, []workload.Secret{
		{Kind: workload.SecretAWSAccessKey, Path: "creds.env"},
	})
	if err := store.ReplaceSecretFindings(ctx, workloadID, workload.SecretSourceVolume, second); err != nil {
		t.Fatalf("replace again: %v", err)
	}

	var secrets int
	err := store.ForEachFinding(ctx, func(view graph.FindingView) error {
		if view.Finding.Properties["finding_type"] != graph.FindingTypeSecret {
			return nil
		}
		secrets++
		if view.Finding.Properties["path"] != "creds.env" {
			t.Fatalf("stale finding kept: %#v", view.Finding.Properties)
		}
		if _, ok := view.Finding.Properties["secret"]; ok {
			t.Fatal("finding stored a secret property")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if secrets != 1 {
		t.Fatalf("secret findings = %d", secrets)
	}
}

func TestAttackPathCombinationIncludesSecretFinding(t *testing.T) {
	ctx := context.Background()
	store := openQueryFixture(t)
	const (
		sg  = "aws:111122223333:us-east-1:network:sg-web"
		web = "aws:111122223333:us-east-1:workload:web"
		db  = "aws:111122223333:us-east-1:datastore:prod"
	)
	node := graph.Node{ID: web, Type: graph.NodeWorkload, Name: "web", Provider: "aws", Region: "us-east-1", AccountID: "111122223333"}
	batch := workload.SecretBatch(node, workload.SecretSourceVolume, []workload.Secret{{
		Kind: workload.SecretPrivateKey, Path: "id_rsa",
	}})
	edge := func(src, dst, typ string) graph.Edge {
		return graph.Edge{ID: src + "|" + dst + "|" + typ, SourceID: src, TargetID: dst, Type: typ}
	}
	batch.Nodes = append([]graph.Node{
		{ID: graph.InternetNodeID, Type: graph.NodeInternet, Name: "Internet"},
		{ID: sg, Type: graph.NodeNetwork, Name: "sg-web", Provider: "aws"},
		node,
		{ID: db, Type: graph.NodeDatastore, Name: "prod-db", Provider: "aws"},
	}, batch.Nodes...)
	batch.Edges = append(batch.Edges,
		edge(graph.InternetNodeID, sg, graph.EdgeReachable),
		edge(sg, web, graph.EdgeReachable),
		edge(web, db, graph.EdgeCanAccess),
	)
	if err := store.UpsertBatch(ctx, batch); err != nil {
		t.Fatalf("seed: %v", err)
	}
	combos, err := store.ListAttackPathCombinations(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(combos) != 1 || combos[0].Finding.Properties["finding_type"] != graph.FindingTypeSecret {
		t.Fatalf("combinations = %+v", combos)
	}
	if combos[0].Finding.Properties["normalized_score"] == nil {
		t.Fatal("secret finding has no score")
	}
}
